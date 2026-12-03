"""Signs rules_active.json so the firewall only runs rules it activated itself.

The COSMOS storage API keeps non-admins away from the rule keys, but anyone
with the bucket's own credentials (or root on the host) could still rewrite
rules_active.json, and the firewall would load it on the next reconnect. With
signing on, the firewall stores an HMAC-SHA256 of each file it activates (as
object metadata, so file and signature change together) and refuses an active
file whose HMAC does not match.

Signing is OFF BY DEFAULT (decision C17, which reverses C16's default). It is a
deployment setting, not a day-to-day one: the plugin variable `rules_signing`
(on | off, default off, Admin Console > Plugins) becomes EAGLEGATE_RULES_SIGNING
for the interface; unset also means off.
The EagleGate page shows it read-only and cannot change it, and the rules file
cannot change it either.

With signing on, create a COSMOS secret EAGLEGATE_RULES_KEY (Admin > Secrets)
holding at least 32 random bytes as hex (`openssl rand -hex 32`); plugin.txt
exposes it to the interface. Restart the interface, then apply the rules once
from the EagleGate Firewall page, which writes the first signed file. Until
then the firewall denies everything: with signing on it never falls back to
unsigned rules, and a missing or unusable key is reported (summary()["error"]).

What the signature does not stop: putting back an OLDER signed copy (with its
metadata). The firewall refuses a lower version on reconnect while it is
running, but not after a restart, when it has nothing to compare against.
"""
import hashlib
import hmac
import os

KEY_ENV = "EAGLEGATE_RULES_KEY"
MODE_ENV = "EAGLEGATE_RULES_SIGNING"  # "off" (default) or "on"; set by the plugin variable rules_signing
MIN_KEY_BYTES = 32
SIGNATURE_METADATA = "eaglegate-hmac"  # S3 user metadata key (x-amz-meta-eaglegate-hmac)
DOMAIN = b"eaglegate-rules-active-v1"  # so this key's MACs can never be reused for anything else


class RulesSigner:
    def __init__(self, key_env=KEY_ENV, mode=None):
        self.key_env = key_env
        self.mode = (os.environ.get(MODE_ENV) if mode is None else mode)
        self.mode = "off" if self.mode in (None, "") else str(self.mode).strip().lower()
        self.enabled = False   # signing is required (even with a broken or missing key: then nothing loads)
        self.error = None      # why the key is unusable
        self.key_configured = False
        self._key = None
        if self.mode == "off":
            return             # an explicit, deployment-level choice; a key that is set is ignored
        self.enabled = True    # anything but "off" fails closed
        if self.mode != "on":
            self.error = f"{MODE_ENV} must be on or off, not {self.mode[:20]!r}"
            return
        key_hex = os.environ.get(key_env)
        if not key_hex:
            self.error = (f"signing is on but no key is configured: create the COSMOS secret {key_env} "
                          f"(openssl rand -hex 32) and restart the interface, or set the plugin "
                          "variable rules_signing to off")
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

    @property
    def usable(self):
        return self.enabled and self._key is not None

    def sign(self, key_path, text):
        """Hex HMAC binding the text to the bucket key it is stored under."""
        body = text.encode("utf-8") if isinstance(text, str) else text
        message = DOMAIN + b"\0" + key_path.encode("utf-8") + b"\0" + body
        return hmac.new(self._key, message, hashlib.sha256).hexdigest()

    def verify(self, key_path, text, signature):
        if not signature:
            return False
        return hmac.compare_digest(self.sign(key_path, text), str(signature))

    def summary(self):
        """For interface_details(); never includes the key."""
        return {"enabled": self.enabled, "mode": self.mode if self.mode in ("on", "off") else "invalid",
                "key_env": self.key_env, "key_configured": self.key_configured, "error": self.error}
