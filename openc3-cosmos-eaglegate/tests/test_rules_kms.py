"""Rules signing by an external key service (decision C20): Vault/OpenBao Transit,
AWS KMS, Google Cloud KMS. The services are stood in for here; in production
they compute the HMAC and EagleGate never holds the key."""
import base64
import hashlib
import hmac
import json

import pytest
from conftest import hk_status, rules_json
from eaglegate_firewall_protocol import EaglegateFirewallProtocol
from eaglegate_rules_kms import (
    KMS_DOMAIN,
    AwsKms,
    GcpKms,
    KmsConfigError,
    KmsUnavailable,
    VaultTransit,
    kms_message,
)
from eaglegate_rules_signing import MODE_ENV, RulesSigner
from test_firewall_protocol import (
    PLUGIN_ARGS,
    ScriptedInterface,
    apids,
    build,
    read_all,
)

V2 = rules_json([{"id": "allow-hk", "action": "ALLOW", "match": {"apid": [2]}}], version=2)
V3 = rules_json([{"id": "allow-all", "action": "ALLOW", "match": {}}], version=3)
SERVICE_KEY = b"k" * 32  # held by the stand-in service only
VAULT_ENV = {"EAGLEGATE_VAULT_ADDR": "https://vault.example:8200", "EAGLEGATE_VAULT_TOKEN": "s.secret-token",
             "EAGLEGATE_RULES_KMS_KEY": "eaglegate-rules"}
AWS_ARN = "arn:aws:kms:us-gov-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
GCP_VERSION = "projects/p1/locations/us/keyRings/ground/cryptoKeys/eaglegate/cryptoKeyVersions/1"


def service_mac(message):
    return hmac.new(SERVICE_KEY, message, hashlib.sha256).digest()


# ---- the message the services MAC --------------------------------------------

def test_the_services_mac_a_small_digest_bound_to_the_bucket_key():
    big = "x" * 100_000
    message = kms_message("DEFAULT/eaglegate/EAGLEGATE/rules_active.json", big)
    assert message.startswith(KMS_DOMAIN + b"\0DEFAULT/eaglegate/EAGLEGATE/rules_active.json\0")
    assert message.endswith(hashlib.sha256(big.encode()).digest()) and len(message) < 200  # AWS limit is 4096
    assert kms_message("a", big) != kms_message("b", big) and kms_message("a", big) != kms_message("a", big + "y")
    assert KMS_DOMAIN != b"eaglegate-rules-active-v1"  # never confusable with the local modes' signatures


# ---- Vault / OpenBao Transit ------------------------------------------------------

class FakeVault:
    """Transit's hmac and verify endpoints, as the stand-in service."""

    def __init__(self):
        self.calls = []
        self.down = False

    def install(self, monkeypatch):
        def request(backend, method, url, headers, body=None):
            self.calls.append((method, url, dict(headers), body))
            if self.down:
                raise KmsUnavailable("Vault unreachable: connection refused")
            assert headers["X-Vault-Token"] == "s.secret-token"
            message = base64.b64decode(body["input"])
            mac = "vault:v1:" + base64.b64encode(service_mac(message)).decode()
            if "/hmac/" in url:
                return {"data": {"hmac": mac}}
            return {"data": {"valid": hmac.compare_digest(mac, body["hmac"])}}

        monkeypatch.setattr(VaultTransit, "_request", request)
        return self


def test_vault_signs_and_verifies_through_transit(monkeypatch):
    fake = FakeVault().install(monkeypatch)
    vault = VaultTransit.from_env({**VAULT_ENV, "EAGLEGATE_VAULT_NAMESPACE": "ground"})
    signature = vault.sign(b"message")
    assert signature.startswith("vault:v1:")
    method, url, headers, body = fake.calls[0]
    assert (method, url) == ("POST", "https://vault.example:8200/v1/transit/hmac/eaglegate-rules/sha2-256")
    assert headers["X-Vault-Namespace"] == "ground" and body == {"input": base64.b64encode(b"message").decode()}
    assert vault.verify(b"message", signature) is True
    assert fake.calls[1][1].endswith("/v1/transit/verify/eaglegate-rules/sha2-256")
    assert vault.verify(b"other", signature) is False
    assert vault.verify(b"message", "aws-kms:abc") is False and len(fake.calls) == 3  # no call for a foreign one


@pytest.mark.parametrize("change, message", [
    ({"EAGLEGATE_VAULT_ADDR": "http://vault:8200"}, "https://"),
    ({"EAGLEGATE_VAULT_TOKEN": ""}, "EAGLEGATE_VAULT_TOKEN is not set"),
    ({"EAGLEGATE_RULES_KMS_KEY": "unset"}, "EAGLEGATE_RULES_KMS_KEY is not set"),
    ({"EAGLEGATE_RULES_KMS_KEY": "a/../b"}, "Transit key name"),
    ({"EAGLEGATE_VAULT_MOUNT": "../sys"}, "mount path"),
])
def test_vault_settings_are_checked(change, message):
    with pytest.raises(KmsConfigError, match=message):
        VaultTransit.from_env({**VAULT_ENV, **change})


def test_vault_http_only_with_the_explicit_lab_switch():
    env = {**VAULT_ENV, "EAGLEGATE_VAULT_ADDR": "http://vault:8200", "EAGLEGATE_VAULT_ALLOW_HTTP": "true"}
    assert VaultTransit.from_env(env).addr == "http://vault:8200"


# ---- AWS KMS ----------------------------------------------------------------------

class KMSInvalidMacException(Exception):
    pass


class FakeAwsClient:
    def __init__(self):
        self.down = False

    def generate_mac(self, KeyId, Message, MacAlgorithm):
        assert (KeyId, MacAlgorithm) == (AWS_ARN, "HMAC_SHA_256") and len(Message) <= 4096
        if self.down:
            raise ConnectionError("could not connect to kms.us-gov-west-1")
        return {"Mac": service_mac(Message), "KeyId": KeyId}

    def verify_mac(self, KeyId, Message, Mac, MacAlgorithm):
        if self.down:
            raise ConnectionError("could not connect")
        if not hmac.compare_digest(Mac, service_mac(Message)):
            raise KMSInvalidMacException("An error occurred (KMSInvalidMacException)")
        return {"MacValid": True}


def test_aws_kms_generate_and_verify_mac():
    client = FakeAwsClient()
    aws = AwsKms(AWS_ARN, region="us-gov-west-1", client=client)
    signature = aws.sign(b"message")
    assert signature.startswith("aws-kms:")
    assert aws.verify(b"message", signature) is True
    assert aws.verify(b"other", signature) is False          # an invalid MAC is an answer
    assert aws.verify(b"message", "aws-kms:not base64!") is False
    assert aws.verify(b"message", "vault:v1:abc") is False
    client.down = True
    with pytest.raises(KmsUnavailable, match="VerifyMac failed"):
        aws.verify(b"message", signature)                     # an outage is not
    with pytest.raises(KmsUnavailable, match="GenerateMac failed"):
        aws.sign(b"message")


@pytest.mark.parametrize("key", [AWS_ARN, "alias/eaglegate-rules", "1234abcd-12ab-34cd-56ef-1234567890ab",
                                 "arn:aws-us-gov:kms:us-gov-west-1:123456789012:alias/eaglegate"])
def test_aws_key_ids_accepted(key):
    assert AwsKms(key).key == key


def test_aws_bad_key_refused():
    with pytest.raises(KmsConfigError, match="AWS KMS key"):
        AwsKms("my key; rm -rf")


# ---- Google Cloud KMS -------------------------------------------------------------

class FakeGcp:
    def __init__(self):
        self.calls = []
        self.tokens = 0

    def install(self, monkeypatch):
        def request(backend, method, url, headers, body=None):
            self.calls.append((method, url, dict(headers), body))
            if "metadata.google.internal" in url:
                assert headers == {"Metadata-Flavor": "Google"}
                self.tokens += 1
                return {"access_token": "ya29.token", "expires_in": 3599}
            assert headers["Authorization"] == "Bearer ya29.token"
            data = base64.b64decode(body["data"])
            mac = base64.b64encode(service_mac(data)).decode()
            if url.endswith(":macSign"):
                return {"mac": mac}
            return {"success": hmac.compare_digest(mac, body["mac"])}

        monkeypatch.setattr(GcpKms, "_request", request)
        return self


def test_gcp_kms_mac_sign_and_verify_with_a_metadata_token(monkeypatch):
    fake = FakeGcp().install(monkeypatch)
    gcp = GcpKms.from_env({"EAGLEGATE_RULES_KMS_KEY": GCP_VERSION})
    signature = gcp.sign(b"message")
    assert signature.startswith(f"gcp-kms:{GCP_VERSION}:")
    assert fake.calls[1][1] == f"https://cloudkms.googleapis.com/v1/{GCP_VERSION}:macSign"
    assert gcp.verify(b"message", signature) is True and gcp.verify(b"other", signature) is False
    assert fake.tokens == 1  # cached until it nearly expires


def test_gcp_only_verifies_versions_of_the_configured_key(monkeypatch):
    fake = FakeGcp().install(monkeypatch)
    gcp = GcpKms(GCP_VERSION, access_token="ya29.token")
    other = GCP_VERSION.replace("cryptoKeys/eaglegate", "cryptoKeys/attacker")
    assert gcp.verify(b"message", f"gcp-kms:{other}:AAAA") is False and fake.calls == []
    newer = GCP_VERSION[:-1] + "2"  # a rotated version of the same key is fine
    mac = base64.b64encode(service_mac(b"message")).decode()
    assert gcp.verify(b"message", f"gcp-kms:{newer}:{mac}") is True


def test_gcp_needs_a_key_version():
    with pytest.raises(KmsConfigError, match="cryptoKeyVersion"):
        GcpKms("projects/p1/locations/us/keyRings/ground/cryptoKeys/eaglegate")


# ---- through the firewall: Vault mode, fail closed ---------------------------------

@pytest.fixture
def vault_mode(monkeypatch):
    monkeypatch.setenv(MODE_ENV, "vault")
    for name, value in VAULT_ENV.items():
        monkeypatch.setenv(name, value)
    return FakeVault().install(monkeypatch)


def restart(store, chunks=()):
    iface = ScriptedInterface(chunks)
    proto = iface.add_protocol(EaglegateFirewallProtocol, PLUGIN_ARGS, "READ")
    proto.store = lambda: store
    iface.connect()
    return iface, proto


def details(iface):
    return iface.details()["read_protocols"][0]["firewall"]["rules_signing"]


def test_vault_mode_signs_on_apply_and_verifies_after_restart(vault_mode):
    iface, proto, store = build()
    assert proto.ruleset.version == -1 and "no signed" in proto.rules_error  # like manual: apply once
    store.pending = V2
    iface.protocol_cmd("RELOAD_RULES", read_write="READ")
    assert proto.ruleset.version == 2 and store.active_signature.startswith("vault:v1:")
    summary = details(iface)
    assert (summary["mode"], summary["key_source"], summary["running_signed"]) == ("vault", "vault", True)
    assert summary["kms_key"] == "transit/eaglegate-rules at https://vault.example:8200"
    assert "s.secret-token" not in json.dumps(details(iface))
    iface2, restarted = restart(store, [hk_status()])
    assert restarted.ruleset.version == 2 and apids(read_all(iface2)) == [2]


def test_vault_mode_checks_each_file_once_not_on_every_reconnect(vault_mode):
    iface, proto, store = build()
    store.pending = V2
    iface.protocol_cmd("RELOAD_RULES", read_write="READ")
    calls = len(vault_mode.calls)
    for _ in range(3):
        iface.connect()
    assert len(vault_mode.calls) == calls and proto.ruleset.version == 2


def test_vault_mode_refuses_a_file_changed_in_the_bucket(vault_mode):
    iface, _, store = build()
    store.pending = V2
    iface.protocol_cmd("RELOAD_RULES", read_write="READ")
    store.active = V3  # changed with the bucket's credentials
    _, proto = restart(store)
    assert proto.ruleset.version == -1 and "failed its signature check" in proto.rules_error


def test_vault_down_at_start_denies_everything_and_says_why(vault_mode):
    iface, _, store = build()
    store.pending = V2
    iface.protocol_cmd("RELOAD_RULES", read_write="READ")
    vault_mode.down = True
    iface2, proto = restart(store, [hk_status()])
    assert proto.ruleset.version == -1 and read_all(iface2) == []
    assert "key service is unavailable" in proto.rules_error


def test_vault_down_while_running_keeps_verified_rules_and_refuses_applies(vault_mode):
    iface, proto, store = build()
    store.pending = V2
    iface.protocol_cmd("RELOAD_RULES", read_write="READ")
    vault_mode.down = True
    iface.connect()                                   # same file: already verified, no call needed
    assert proto.ruleset.version == 2 and proto.rules_error is None
    store.pending = V3
    iface.protocol_cmd("RELOAD_RULES", read_write="READ")
    assert proto.ruleset.version == 2 and "could not sign" in proto.rules_error
    assert store.active == V2                         # nothing half-applied


def test_a_file_signed_under_a_local_mode_is_refused_without_asking_vault(vault_mode, monkeypatch):
    monkeypatch.setenv(MODE_ENV, "auto")  # signed by auto first...
    from test_rules_signing import FakeKeyHash
    FakeKeyHash().install(monkeypatch)
    _, _, store = build()
    assert store.active_signature and not store.active_signature.startswith("vault:")
    monkeypatch.setenv(MODE_ENV, "vault")  # ...then the deployment moves to Vault
    calls = len(vault_mode.calls)
    _, proto = restart(store)
    assert proto.ruleset.version == -1 and "failed its signature check" in proto.rules_error
    assert len(vault_mode.calls) == calls


def test_misconfigured_vault_mode_fails_closed(monkeypatch):
    monkeypatch.setenv(MODE_ENV, "vault")
    monkeypatch.setenv("EAGLEGATE_VAULT_ADDR", "https://vault.example:8200")
    signer = RulesSigner()
    assert signer.enabled and not signer.usable and "vault signing is misconfigured" in signer.error


@pytest.mark.parametrize("mount", ["..", "transit/..", "./transit", "a//b"])
def test_vault_mount_cannot_leave_its_path(mount):
    with pytest.raises(KmsConfigError):
        VaultTransit(VAULT_ENV["EAGLEGATE_VAULT_ADDR"], "t", "k", mount=mount)


@pytest.mark.parametrize("key", ["..", "."])
def test_vault_key_cannot_be_a_dot_path(key):
    with pytest.raises(KmsConfigError):
        VaultTransit(VAULT_ENV["EAGLEGATE_VAULT_ADDR"], "t", key)


def test_vault_nested_mount_is_fine():
    assert VaultTransit(VAULT_ENV["EAGLEGATE_VAULT_ADDR"], "t", "k", mount="ground/transit").mount == "ground/transit"


def test_unset_plugin_variables_mean_not_used():
    vault = VaultTransit.from_env({**VAULT_ENV, "EAGLEGATE_VAULT_NAMESPACE": "unset", "EAGLEGATE_VAULT_MOUNT": "transit"})
    assert vault.namespace is None and vault.context is None
    assert AwsKms.from_env({"EAGLEGATE_RULES_KMS_KEY": AWS_ARN, "EAGLEGATE_AWS_REGION": "unset"}).region is None


@pytest.mark.parametrize("plugin", ["openc3-cosmos-eaglegate", "openc3-cosmos-eaglegate-sdls"])
def test_plugin_txt_wires_each_key_service_only_in_its_mode(plugin):
    import os

    from conftest import ROOT
    with open(os.path.join(ROOT, "..", plugin, "plugin.txt")) as f:
        text = f.read()
    for variable in ("rules_kms_key unset", "rules_vault_addr unset", "rules_vault_mount transit",
                     "rules_vault_namespace unset", "rules_aws_region unset"):
        assert f"VARIABLE {variable}\n" in text
    vault = text.split("<% if signing_mode == 'vault' %>")[1].split("<% end %>")[0]
    assert "SECRET ENV EAGLEGATE_VAULT_TOKEN EAGLEGATE_VAULT_TOKEN" in vault
    assert "ENV EAGLEGATE_VAULT_ADDR <%= rules_vault_addr %>" in vault
    aws = text.split("<% if signing_mode == 'aws-kms' %>")[1].split("<% end %>")[0]
    assert "ENV EAGLEGATE_AWS_REGION <%= rules_aws_region %>" in aws
    kms = text.split("<% if ['vault', 'aws-kms', 'gcp-kms'].include?(signing_mode) %>")[1].split("<% end %>")[0]
    assert "ENV EAGLEGATE_RULES_KMS_KEY <%= rules_kms_key %>" in kms
