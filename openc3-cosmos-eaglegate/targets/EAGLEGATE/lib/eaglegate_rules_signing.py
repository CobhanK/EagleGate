"""Signs rules_active.json so the firewall only runs rules it activated itself.

The COSMOS storage API keeps non-admins away from the rule keys, but anyone
with the bucket's own credentials (or root on the host) could still rewrite
rules_active.json, and the firewall would load it on the next reconnect. With
signing on, the firewall stores an HMAC-SHA256 of each file it activates (as
object metadata, so file and signature change together) and refuses an active
file whose HMAC does not match.

Three modes (decision C19). A deployment setting, not a day-to-day one: the
plugin variable `rules_signing` (Admin Console > Plugins) becomes
EAGLEGATE_RULES_SIGNING for the interface. The EagleGate page shows it
read-only, and the rules file cannot change it.

  auto    (default; also when unset) The firewall generates a random 32-byte key
          (Python's `secrets`) the first time it needs one and keeps it in
          COSMOS's Valkey, which has its own credentials, separate from the
          bucket's. No setup. Protects against someone who can change the
          bucket but not read Valkey. On first use ("bootstrap") it signs the
          rules it finds, trusting them once; the audit log records that.
  manual  The key comes from outside EagleGate: the COSMOS secret
          EAGLEGATE_RULES_KEY (at least 32 bytes as hex, `openssl rand -hex 32`),
          which plugin.txt exposes to the interface. Use it to supply the key
          from your own key management. Until the rules are applied once from
          the page, the firewall denies everything. ("on" is accepted as an old
          name for manual.)
  vault, aws-kms, gcp-kms
          An external key service computes and checks the HMAC, so the key never
          enters COSMOS (decision C20; eaglegate_rules_kms.py). Like manual: apply
          the rules once from the page to create the first signed file.
  off     No signing.

With signing enabled (auto or manual) the firewall never falls back to
unsigned rules, and a key it cannot get is reported (summary()["error"]): it
then loads and applies nothing (fail closed).

No new cryptography: HMAC-SHA256 from Python's hmac module, keys from secrets.

What the signature does not stop: putting back an OLDER signed copy (with its
metadata). The firewall refuses a lower version on reconnect while it is
running, but not after a restart, when it has nothing to compare against.
In auto mode, anyone who can read Valkey (or root on the host) can read the key;
and if Valkey loses the key, the next start bootstraps again, trusting whatever
rules the bucket holds then (recorded in the audit log).
"""
import hashlib
import hmac
import os
import secrets
from datetime import datetime, timezone

KEY_ENV = "EAGLEGATE_RULES_KEY"
MODE_ENV = "EAGLEGATE_RULES_SIGNING"  # auto (default), manual or off; the plugin variable rules_signing
KMS_MODES = ("vault", "aws-kms", "gcp-kms")  # eaglegate_rules_kms.py
MODES = ("auto", "manual", *KMS_MODES, "off")
ALIASES = {"on": "manual"}            # the name C16/C17 used for manual
DEFAULT_MODE = "auto"
MIN_KEY_BYTES = 32
AUTO_KEY_BYTES = 32
SIGNATURE_METADATA = "eaglegate-hmac"  # S3 user metadata key (x-amz-meta-eaglegate-hmac)
DOMAIN = b"eaglegate-rules-active-v1"  # so this key's MACs can never be reused for anything else


def auto_key_name(scope, target_name):
    """The Valkey hash holding a target's auto-generated key."""
    return f"{scope}__EAGLEGATE__RULES_SIGNING__{target_name}"


class AutoKeyStore:
    """The auto mode key in a Valkey hash: key (hex), created_at, bootstrapped (0/1).
    HSETNX creates it exactly once, even when two processes start together."""

    def __init__(self, name):
        self.name = name

    def get_or_create(self):
        """(key bytes, created_at, bootstrapped). Raises on a Valkey failure."""
        if self._hsetnx(self.name, "key", secrets.token_hex(AUTO_KEY_BYTES)):
            self._hset(self.name, "created_at", datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
            self._hset(self.name, "bootstrapped", "0")
        key_hex = _text(self._hget(self.name, "key"))
        key = bytes.fromhex(key_hex or "")
        if len(key) < MIN_KEY_BYTES:
            raise ValueError(f"the stored key in {self.name} is unusable")
        return key, _text(self._hget(self.name, "created_at")), _text(self._hget(self.name, "bootstrapped")) == "1"

    def mark_bootstrapped(self):
        self._hset(self.name, "bootstrapped", "1")

    # ---- COSMOS boundary: separate methods so tests need no Valkey -----------

    def _hsetnx(self, key, field, value):
        from openc3.utilities.store import Store

        return Store.instance().hsetnx(key, field, value)

    def _hset(self, key, field, value):
        from openc3.utilities.store import Store

        return Store.instance().hset(key, field, value)

    def _hget(self, key, field):
        from openc3.utilities.store import Store

        return Store.instance().hget(key, field)


def _text(value):
    return value.decode() if isinstance(value, bytes) else value


class RulesSigner:
    def __init__(self, key_env=KEY_ENV, mode=None):
        self.key_env = key_env
        raw = os.environ.get(MODE_ENV) if mode is None else mode
        raw = DEFAULT_MODE if raw in (None, "") else str(raw).strip().lower()
        self.mode = ALIASES.get(raw, raw)
        self.enabled = False   # signing is required (even with a broken or missing key: then nothing loads)
        self.error = None      # why the key is unusable
        self.key_configured = False
        self.key_created_at = None   # auto: when the key was generated
        self.bootstrapped = True     # auto: False until the first signed save after the key was made
        self._key = None
        self.backend = None          # an external key service (KMS_MODES)
        if self.mode == "off":
            return             # an explicit, deployment-level choice; a key that is set is ignored
        self.enabled = True    # anything but "off" fails closed
        if self.mode not in MODES:
            self.error = f"{MODE_ENV} must be one of {', '.join(MODES)}, not {raw[:20]!r}"
            return
        if self.mode == "auto":
            self.error = "the auto signing key has not been read from Valkey yet"
            return             # prepare() gets it
        if self.mode in KMS_MODES:
            from eaglegate_rules_kms import KmsConfigError, make_backend
            try:
                self.backend = make_backend(self.mode, os.environ)
            except KmsConfigError as error:
                self.error = f"{self.mode} signing is misconfigured: {error}"
                return
            self.key_configured = True
            return
        key_hex = os.environ.get(key_env)
        if not key_hex:
            self.error = (f"manual signing needs a key: create the COSMOS secret {key_env} "
                          f"(openssl rand -hex 32) and restart the interface, or set the plugin "
                          "variable rules_signing to auto")
            return
        self.key_configured = True
        try:
            key = bytes.fromhex(key_hex.strip())
        except ValueError:
            self.error = f"{key_env} must hold the key as hex"
            return
        if len(key) < MIN_KEY_BYTES:
            self.error = f"the key in {key_env} must be at least {MIN_KEY_BYTES} bytes"
            return
        self._key = key

    def prepare(self, key_store):
        """Auto mode: read (or create) the key in Valkey. Returns usable; on a
        failure the reason is in error and nothing is signed or verified."""
        if self.mode != "auto" or self._key is not None:
            return self.usable
        try:
            key, created_at, bootstrapped = key_store.get_or_create()
        except Exception as error:  # noqa: BLE001 -- Valkey down or a damaged key: fail closed, say why
            self.error = f"could not get the auto signing key from Valkey: {type(error).__name__}: {error}"
            return False
        self._key, self.key_created_at, self.bootstrapped = key, created_at, bootstrapped
        self.key_configured, self.error = True, None
        return True

    def bootstrap_done(self, key_store):
        if self.mode == "auto" and not self.bootstrapped:
            key_store.mark_bootstrapped()
            self.bootstrapped = True

    @property
    def usable(self):
        return self.enabled and (self._key is not None or self.backend is not None)

    def sign(self, key_path, text):
        """The signature binding the text to the bucket key it is stored under: a hex
        HMAC (auto, manual), or the key service's (raises KmsUnavailable)."""
        if self.backend is not None:
            from eaglegate_rules_kms import kms_message
            return self.backend.sign(kms_message(key_path, text))
        body = text.encode("utf-8") if isinstance(text, str) else text
        message = DOMAIN + b"\0" + key_path.encode("utf-8") + b"\0" + body
        return hmac.new(self._key, message, hashlib.sha256).hexdigest()

    def verify(self, key_path, text, signature):
        if not signature:
            return False
        if self.backend is not None:  # the service decides; raises KmsUnavailable when it can't
            from eaglegate_rules_kms import kms_message
            return self.backend.verify(kms_message(key_path, text), str(signature))
        return hmac.compare_digest(self.sign(key_path, text), str(signature))

    def summary(self):
        """For interface_details(); never includes the key."""
        source = {"auto": "valkey", "manual": "secret"}.get(self.mode, self.mode if self.mode in KMS_MODES else None)
        return {"enabled": self.enabled, "mode": self.mode if self.mode in MODES else "invalid",
                "key_source": source, "key_env": self.key_env, "key_configured": self.key_configured,
                "key_created_at": self.key_created_at, "bootstrapped": self.bootstrapped,
                "kms_key": self.backend.label if self.backend is not None else None,
                "error": self.error}
