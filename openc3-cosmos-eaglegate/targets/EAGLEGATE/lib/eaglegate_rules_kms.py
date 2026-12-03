"""External key services for rules signing (decision C20): the HMAC is computed
and checked by the key service, so the key never enters COSMOS.

  vault    HashiCorp Vault or OpenBao, Transit secrets engine:
           POST {addr}/v1/{mount}/hmac/{key}/sha2-256    and  .../verify/{key}/sha2-256
           Standard library HTTPS (urllib); token in the COSMOS secret EAGLEGATE_VAULT_TOKEN.
  aws-kms  AWS KMS HMAC key (key spec HMAC_256): GenerateMac / VerifyMac with HMAC_SHA_256,
           through boto3, which COSMOS's own Python package already depends on. Credentials:
           boto3's usual chain (instance or task role, or AWS_* environment variables).
  gcp-kms  Google Cloud KMS MAC key (purpose MAC, HMAC_SHA256): cryptoKeyVersions macSign /
           macVerify over the REST API (urllib). Access token from the GCP metadata server
           (VM, GKE workload identity), or EAGLEGATE_GCP_ACCESS_TOKEN.

No cryptography here: the services compute HMAC-SHA256. EagleGate only builds the
message and compares the services' answers.

The message (decision C20, chosen by the project owner): the services MAC a digest,
not the whole file, because AWS GenerateMac accepts at most 4096 bytes:

  "eaglegate-rules-active-kms-v1" \\0 bucket key path \\0 SHA-256(file bytes)

Binding the file through SHA-256 relies on its collision resistance, the property
digital signatures rely on too. The domain label differs from the local modes'
("eaglegate-rules-active-v1"), so a signature from one scheme never verifies in
the other.

Signatures are stored with a prefix naming the service, so a file signed under
another mode or service is refused instead of sent to the wrong service:
  vault:v<N>:<base64>                       (Vault's own format, with the key version)
  aws-kms:<base64>
  gcp-kms:<cryptoKeyVersion name>:<base64>  (the version that signed; verified only if it
                                             belongs to the configured key)

When a service can't be reached, sign/verify raise KmsUnavailable and the firewall
fails closed: it keeps the rules it already verified, refuses new applies, and on a
fresh start denies everything until the service is back (the project owner's choice).
"""
import base64
import hashlib
import json
import re
import ssl
import time
import urllib.error
import urllib.request

KMS_MODES = ("vault", "aws-kms", "gcp-kms")
KMS_DOMAIN = b"eaglegate-rules-active-kms-v1"
TIMEOUT = 5.0        # seconds per call; only used when rules load or are applied
MAX_REPLY = 64 * 1024
_SEGMENT = r"(?!\.{1,2}(?:/|$))[A-Za-z0-9_.-]+"  # no "." or ".." segments (they would leave the mount)
VAULT_KEY_NAME = re.compile(r"(?!\.{1,2}$)[A-Za-z0-9_.-]{1,128}")
VAULT_MOUNT = re.compile(rf"{_SEGMENT}(?:/{_SEGMENT})*")
AWS_KEY = re.compile(r"(arn:aws[a-z-]*:kms:[a-z0-9-]+:\d{12}:(key|alias)/[A-Za-z0-9/_-]+"
                     r"|alias/[A-Za-z0-9/_-]+|[0-9a-fA-F-]{36}|mrk-[0-9a-f]{32})")
GCP_VERSION = re.compile(r"projects/[a-z0-9-]+/locations/[a-z0-9-]+/keyRings/[A-Za-z0-9_-]+"
                         r"/cryptoKeys/[A-Za-z0-9_-]+/cryptoKeyVersions/\d+")
GCP_METADATA_TOKEN = ("http://metadata.google.internal/computeMetadata/v1/instance/"
                      "service-accounts/default/token")


class KmsConfigError(Exception):
    """The deployment's settings for the key service are wrong (nothing will work)."""


class KmsUnavailable(Exception):
    """The key service could not answer (network, credentials, permissions)."""


def kms_message(key_path, text):
    body = text.encode("utf-8") if isinstance(text, str) else text
    return KMS_DOMAIN + b"\0" + key_path.encode("utf-8") + b"\0" + hashlib.sha256(body).digest()


def _b64(data):
    return base64.b64encode(data).decode("ascii")


def _required(env, name, hint):
    value = (env.get(name) or "").strip()
    if not value or value.lower() in ("none", "unset"):
        raise KmsConfigError(f"{name} is not set ({hint})")
    return value


def _optional(env, name):
    value = (env.get(name) or "").strip()
    return None if value.lower() in ("", "none", "unset") else value


def make_backend(mode, env):
    if mode == "vault":
        return VaultTransit.from_env(env)
    if mode == "aws-kms":
        return AwsKms.from_env(env)
    if mode == "gcp-kms":
        return GcpKms.from_env(env)
    raise KmsConfigError(f"unknown key service {mode!r}")


class _Http:
    """JSON over HTTPS with the standard library (separate so tests need no network)."""

    context = None

    def _request(self, method, url, headers, body=None):
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(url, data=data, method=method,
                                         headers={"Content-Type": "application/json", **headers})
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT, context=self.context) as reply:
                return json.loads(reply.read(MAX_REPLY) or b"{}")
        except urllib.error.HTTPError as error:
            # The body may name the problem (permission denied, key not found); never the token
            detail = error.read(512).decode("utf-8", "replace").replace("\n", " ")
            raise KmsUnavailable(f"HTTP {error.code} from {self.service}: {detail[:200]}") from None
        except (urllib.error.URLError, OSError, ValueError) as error:
            raise KmsUnavailable(f"{self.service} unreachable: {error}") from None


class VaultTransit(_Http):
    service = "Vault"

    def __init__(self, addr, token, key, mount="transit", namespace=None, cacert=None, allow_http=False):
        if not addr.startswith("https://") and not (allow_http and addr.startswith("http://")):
            raise KmsConfigError("EAGLEGATE_VAULT_ADDR must be an https:// URL (the token travels with every "
                                 "request); EAGLEGATE_VAULT_ALLOW_HTTP=true permits http:// for a lab only")
        if not VAULT_KEY_NAME.fullmatch(key):
            raise KmsConfigError("EAGLEGATE_RULES_KMS_KEY must be a Vault Transit key name")
        if not VAULT_MOUNT.fullmatch(mount):
            raise KmsConfigError("EAGLEGATE_VAULT_MOUNT must be a mount path such as transit")
        self.addr, self.token, self.key, self.mount = addr.rstrip("/"), token, key, mount
        self.namespace = namespace
        self.context = ssl.create_default_context(cadata=cacert) if cacert else None
        self.label = f"{self.mount}/{self.key} at {self.addr}"

    @classmethod
    def from_env(cls, env):
        return cls(
            addr=_required(env, "EAGLEGATE_VAULT_ADDR", "plugin variable rules_vault_addr"),
            token=_required(env, "EAGLEGATE_VAULT_TOKEN", "COSMOS secret EAGLEGATE_VAULT_TOKEN"),
            key=_required(env, "EAGLEGATE_RULES_KMS_KEY", "plugin variable rules_kms_key: the Transit key name"),
            mount=(env.get("EAGLEGATE_VAULT_MOUNT") or "transit").strip().strip("/"),
            namespace=_optional(env, "EAGLEGATE_VAULT_NAMESPACE"),
            cacert=_optional(env, "EAGLEGATE_VAULT_CACERT"),
            allow_http=(env.get("EAGLEGATE_VAULT_ALLOW_HTTP") or "").strip().lower() == "true")

    def _call(self, op, body):
        headers = {"X-Vault-Token": self.token}
        if self.namespace:
            headers["X-Vault-Namespace"] = self.namespace
        url = f"{self.addr}/v1/{self.mount}/{op}/{self.key}/sha2-256"
        reply = self._request("POST", url, headers, body)
        data = reply.get("data") if isinstance(reply, dict) else None
        if not isinstance(data, dict):
            raise KmsUnavailable(f"unexpected answer from Vault {op}")
        return data

    def sign(self, message):
        mac = self._call("hmac", {"input": _b64(message)}).get("hmac")
        if not isinstance(mac, str) or not mac.startswith("vault:v"):
            raise KmsUnavailable("Vault returned no HMAC")
        return mac

    def verify(self, message, signature):
        if not str(signature).startswith("vault:v"):
            return False
        return self._call("verify", {"input": _b64(message), "hmac": signature}).get("valid") is True


class AwsKms:
    service = "AWS KMS"

    def __init__(self, key, region=None, client=None):
        if not AWS_KEY.fullmatch(key):
            raise KmsConfigError("EAGLEGATE_RULES_KMS_KEY must be an AWS KMS key ARN, key id or alias/...")
        self.key, self.region, self._client = key, region, client
        self.label = f"{key}" + (f" ({region})" if region else "")

    @classmethod
    def from_env(cls, env):
        return cls(key=_required(env, "EAGLEGATE_RULES_KMS_KEY", "plugin variable rules_kms_key: the key ARN"),
                   region=_optional(env, "EAGLEGATE_AWS_REGION"))

    def client(self):
        if self._client is None:
            try:
                import boto3  # provided by COSMOS's openc3 package
            except ImportError:
                raise KmsUnavailable("boto3 is not installed in this container") from None
            self._client = boto3.client("kms", region_name=self.region)
        return self._client

    def sign(self, message):
        try:
            reply = self.client().generate_mac(KeyId=self.key, Message=message, MacAlgorithm="HMAC_SHA_256")
        except Exception as error:  # noqa: BLE001  (botocore errors: unavailable, fail closed)
            raise KmsUnavailable(f"AWS KMS GenerateMac failed: {type(error).__name__}: {error}") from None
        return "aws-kms:" + _b64(reply["Mac"])

    def verify(self, message, signature):
        if not str(signature).startswith("aws-kms:"):
            return False
        try:
            mac = base64.b64decode(str(signature)[len("aws-kms:"):], validate=True)
        except ValueError:
            return False
        try:
            reply = self.client().verify_mac(KeyId=self.key, Message=message, Mac=mac,
                                             MacAlgorithm="HMAC_SHA_256")
        except Exception as error:  # noqa: BLE001
            if type(error).__name__ == "KMSInvalidMacException" or "KMSInvalidMac" in str(error):
                return False  # a wrong MAC is an answer, not an outage
            raise KmsUnavailable(f"AWS KMS VerifyMac failed: {type(error).__name__}: {error}") from None
        return reply.get("MacValid") is True


class GcpKms(_Http):
    service = "Google Cloud KMS"
    API = "https://cloudkms.googleapis.com/v1/"

    def __init__(self, version, access_token=None):
        if not GCP_VERSION.fullmatch(version):
            raise KmsConfigError("EAGLEGATE_RULES_KMS_KEY must be a cryptoKeyVersion name: projects/P/locations/"
                                 "L/keyRings/R/cryptoKeys/K/cryptoKeyVersions/N")
        self.version = version
        self.crypto_key = version.split("/cryptoKeyVersions/")[0]
        self.fixed_token = access_token
        self._token, self._token_expires = None, 0.0
        self.label = version

    @classmethod
    def from_env(cls, env):
        return cls(_required(env, "EAGLEGATE_RULES_KMS_KEY", "plugin variable rules_kms_key: the key version"),
                   access_token=_optional(env, "EAGLEGATE_GCP_ACCESS_TOKEN"))

    def token(self):
        if self.fixed_token:
            return self.fixed_token
        if self._token and time.monotonic() < self._token_expires:
            return self._token
        reply = self._request("GET", GCP_METADATA_TOKEN, {"Metadata-Flavor": "Google"})
        if not isinstance(reply.get("access_token"), str):
            raise KmsUnavailable("the GCP metadata server returned no access token")
        self._token = reply["access_token"]
        self._token_expires = time.monotonic() + max(0, int(reply.get("expires_in", 0)) - 60)
        return self._token

    def _call(self, version, op, body):
        return self._request("POST", f"{self.API}{version}:{op}", {"Authorization": f"Bearer {self.token()}"}, body)

    def sign(self, message):
        mac = self._call(self.version, "macSign", {"data": _b64(message)}).get("mac")
        if not isinstance(mac, str):
            raise KmsUnavailable("Google Cloud KMS returned no MAC")
        return f"gcp-kms:{self.version}:{mac}"

    def verify(self, message, signature):
        parts = str(signature).split(":", 2)
        if len(parts) != 3 or parts[0] != "gcp-kms":
            return False
        version, mac = parts[1], parts[2]
        # Only versions of the configured key: a signature can't point us at another key
        if not GCP_VERSION.fullmatch(version) or not version.startswith(self.crypto_key + "/cryptoKeyVersions/"):
            return False
        return self._call(version, "macVerify", {"data": _b64(message), "mac": mac}).get("success") is True
