"""Signed rules_active.json: the firewall only runs rules it activated itself."""
import json

import pytest
from conftest import hk_status, rules_json, shipped_rules_text
from eaglegate_firewall_protocol import EaglegateFirewallProtocol
from eaglegate_rules_signing import KEY_ENV, MODE_ENV, RulesSigner
from test_firewall_protocol import (
    PLUGIN_ARGS,
    ScriptedInterface,
    apids,
    build,
    read_all,
)

KEY = "11" * 32
OTHER_KEY = "22" * 32
V2 = rules_json([{"id": "allow-all", "action": "ALLOW", "match": {}}], version=2)
V3 = rules_json([{"id": "allow-all-v3", "action": "ALLOW", "match": {}}], version=3)


@pytest.fixture
def signing(monkeypatch):
    monkeypatch.setenv(MODE_ENV, "on")
    monkeypatch.setenv(KEY_ENV, KEY)


def restart(store, chunks=()):
    """A new interface process reading the same bucket (container restart)."""
    iface = ScriptedInterface(chunks)
    proto = iface.add_protocol(EaglegateFirewallProtocol, PLUGIN_ARGS, "READ")
    proto.store = lambda: store
    iface.connect()
    return iface, proto


def signed_store():
    """A store whose active file is V2, applied (and signed) by the firewall."""
    iface, proto, store = build()
    store.pending = V2
    iface.protocol_cmd("RELOAD_RULES", read_write="READ")
    assert proto.rules_signed and store.active_signature
    return store


def firewall(iface):
    return iface.details()["read_protocols"][0]["firewall"]


def test_signing_is_off_only_when_the_deployment_says_so():
    """conftest sets EAGLEGATE_RULES_SIGNING=off (the plugin variable rules_signing)."""
    iface, _proto, store = build()
    store.pending = V2
    iface.protocol_cmd("RELOAD_RULES", read_write="READ")
    assert store.active_signature is None
    assert firewall(iface)["rules_signing"] == {
        "enabled": False, "mode": "off", "key_source": None, "key_env": KEY_ENV, "key_configured": False,
        "key_created_at": None, "bootstrapped": True, "kms_key": None, "error": None, "running_signed": False}


def test_signing_is_auto_by_default(monkeypatch):
    """Decision C19: unset means auto, which needs no key from anyone."""
    monkeypatch.delenv(MODE_ENV)
    signer = RulesSigner()
    assert signer.enabled and signer.mode == "auto" and not signer.usable  # until prepare()
    assert signer.summary()["key_source"] == "valkey"


def test_manual_without_a_key_says_what_to_do(monkeypatch):
    monkeypatch.setenv(MODE_ENV, "manual")
    signer = RulesSigner()
    assert signer.enabled and not signer.usable
    assert "manual signing needs a key" in signer.error and KEY_ENV in signer.error


def test_manual_without_a_key_denies_everything_and_says_why(monkeypatch):
    monkeypatch.setenv(MODE_ENV, "manual")
    iface, proto, store = build([hk_status()])
    assert proto.ruleset.version == -1 and read_all(iface) == []
    assert "manual signing needs a key" in proto.rules_error
    store.pending = V2
    iface.protocol_cmd("RELOAD_RULES", read_write="READ")  # cannot bootstrap without a key
    assert proto.ruleset.version == -1 and store.active_signature is None


def test_a_bad_mode_fails_closed(monkeypatch):
    monkeypatch.setenv(MODE_ENV, "maybe")
    signer = RulesSigner()
    assert signer.enabled and not signer.usable and "must be one of auto, manual, vault, aws-kms, gcp-kms, off" in signer.error
    assert signer.summary()["mode"] == "invalid"


def test_on_is_the_old_name_for_manual_and_the_summary_never_shows_the_key(monkeypatch):
    monkeypatch.setenv(KEY_ENV, KEY)
    off = RulesSigner()
    assert not off.enabled and not off.key_configured
    monkeypatch.setenv(MODE_ENV, "ON ")
    on = RulesSigner()
    assert on.usable and on.mode == "manual"
    assert on.summary() == {"enabled": True, "mode": "manual", "key_source": "secret", "key_env": KEY_ENV,
                            "key_configured": True, "key_created_at": None, "bootstrapped": True,
                            "kms_key": None, "error": None}
    assert KEY not in json.dumps(on.summary())


def test_the_rules_file_cannot_turn_signing_off(signing):
    iface, proto, store = build()
    assert proto.signer.enabled and "signing" not in json.dumps(proto.ruleset.settings)
    store.pending = V2.replace('"rules"', '"settings": {"rules_signing": "off"}, "rules"', 1)
    iface.protocol_cmd("RELOAD_RULES", read_write="READ")
    assert proto.ruleset.version == -1 or proto.ruleset.version == 1  # refused: unknown setting
    assert "rules_signing" in (proto.rules_error or "")


def test_signed_active_survives_restart(signing):
    store = signed_store()
    iface, proto = restart(store, [hk_status()])
    assert proto.ruleset.version == 2 and proto.rules_source == "active" and proto.rules_signed
    assert firewall(iface)["rules_signing"]["running_signed"] is True


def test_file_changed_in_bucket_is_refused_at_startup(signing):
    store = signed_store()
    store.active = V2.replace('"ALLOW"', '"DENY"')  # edited with the bucket's own credentials
    iface, proto = restart(store, [hk_status()])
    assert proto.ruleset.version == -1 and read_all(iface) == []  # fail closed
    assert "failed its signature check" in proto.rules_error


def test_file_changed_while_running_keeps_last_known_good(signing):
    iface, proto, store = build()
    store.pending = V2
    iface.protocol_cmd("RELOAD_RULES", read_write="READ")
    store.active = V3  # tampered, with the old signature
    iface.chunks = [hk_status()]
    iface.connect()
    assert proto.ruleset.version == 2 and "signature check" in proto.rules_error
    assert apids(read_all(iface)) == [2]


def test_signature_cannot_be_moved_to_another_file(signing):
    """The MAC covers the bucket key, so a signature made for one key fails on another."""
    store = signed_store()
    store.active_signature = RulesSigner().sign(store.keys["pending"], store.active)
    _, proto = restart(store)
    assert proto.ruleset.version == -1


def test_wrong_key_is_refused(signing, monkeypatch):
    store = signed_store()
    monkeypatch.setenv(KEY_ENV, OTHER_KEY)
    _, proto = restart(store)
    assert proto.ruleset.version == -1 and "different key" in proto.rules_error


def test_missing_signature_or_file_never_falls_back_to_unsigned_rules(signing):
    store = signed_store()
    store.active_signature = None
    _, proto = restart(store)
    assert proto.ruleset.version == -1
    store.active = None  # deleted: the plugin original must NOT be used instead
    _, proto = restart(store)
    assert proto.ruleset.version == -1 and "no signed" in proto.rules_error


def test_first_apply_bootstraps_signing(signing):
    """Turning signing on: deny-all until an admin applies the rules once."""
    iface, proto, store = build()
    assert proto.ruleset.version == -1 and "no signed" in proto.rules_error
    store.pending = shipped_rules_text()
    iface.protocol_cmd("RELOAD_RULES", read_write="READ")
    assert proto.ruleset.version == 1 and proto.rules_signed
    _, restarted = restart(store)
    assert restarted.ruleset.version == 1


def test_reapplying_repairs_a_tampered_file(signing):
    store = signed_store()
    store.active = V3  # tampered
    iface, proto = restart(store)
    assert proto.ruleset.version == -1
    store.pending = V2
    iface.protocol_cmd("RELOAD_RULES", read_write="READ")
    assert proto.ruleset.version == 2
    assert restart(store)[1].ruleset.version == 2


def test_older_signed_copy_is_refused_while_running(signing):
    iface, proto, store = build()
    store.pending = V2
    iface.protocol_cmd("RELOAD_RULES", read_write="READ")
    old = (store.active, store.active_signature)  # an attacker keeps a copy of v2
    store.pending = V3
    iface.protocol_cmd("RELOAD_RULES", read_write="READ")
    store.active, store.active_signature = old  # and puts it back
    iface.connect()
    assert proto.ruleset.version == 3 and "rollback" in proto.rules_error


def test_restoring_an_older_version_through_apply_is_allowed(signing):
    """Rollback protection only applies to files changed behind the firewall's back."""
    iface, proto, store = build()
    store.pending = V3
    iface.protocol_cmd("RELOAD_RULES", read_write="READ")
    store.pending = V2
    iface.protocol_cmd("RELOAD_RULES", read_write="READ")
    assert proto.ruleset.version == 2
    iface.connect()
    assert proto.ruleset.version == 2 and proto.rules_error is None


@pytest.mark.parametrize("bad_key, reason", [("not hex", "as hex"), ("11" * 16, "at least 32 bytes")])
def test_misconfigured_key_loads_nothing_and_refuses_apply(monkeypatch, bad_key, reason):
    monkeypatch.setenv(MODE_ENV, "on")
    monkeypatch.setenv(KEY_ENV, bad_key)
    iface, proto, store = build()
    assert proto.ruleset.version == -1 and reason in proto.rules_error
    store.pending = V2
    iface.protocol_cmd("RELOAD_RULES", read_write="READ")
    assert proto.ruleset.version == -1 and "cannot apply" in proto.rules_error
    assert store.active is None
    assert firewall(iface)["rules_signing"]["error"]


def test_key_never_appears_in_details_or_logs(signing, log):
    iface, _, store = build()
    store.pending = V2
    iface.protocol_cmd("RELOAD_RULES", read_write="READ")
    text = json.dumps(firewall(iface), default=str) + json.dumps(log)
    assert KEY not in text and KEY.upper() not in text


def _plugin_txt(path):
    with open(path) as f:
        return f.read()


@pytest.mark.parametrize("path", ["PLUGIN_TXT", "SDLS_PLUGIN_TXT"])
def test_plugin_txt_signs_by_default_and_wires_the_secret(path):
    """Decision C19: variable rules_signing defaults to auto and becomes the interface's ENV;
    the key secret is exposed only for manual (auto and off must not require it to exist)."""
    import conftest
    text = _plugin_txt(conftest.PLUGIN_TXT if path == "PLUGIN_TXT"
                       else conftest.PLUGIN_TXT.replace("openc3-cosmos-eaglegate", "openc3-cosmos-eaglegate-sdls"))
    assert "VARIABLE rules_signing auto\n" in text
    assert f"ENV {MODE_ENV} <%= rules_signing %>" in text
    lines = text.splitlines()
    secret = next(i for i, l in enumerate(lines) if l.strip() == f"SECRET ENV {KEY_ENV} {KEY_ENV}")
    assert lines[secret - 1].startswith("<% if") and "'manual'" in lines[secret - 1] \
        and "'on'" in lines[secret - 1]  # the secret only for manual (or its old name)
    assert lines[secret + 1].strip() == "<% end %>"


# ---- auto mode (decision C19): a key EagleGate generates and keeps in Valkey ----

class FakeKeyHash:
    """Stands in for the Valkey hash behind AutoKeyStore."""

    def __init__(self):
        self.hashes = {}
        self.down = False

    def install(self, monkeypatch):
        from eaglegate_rules_signing import AutoKeyStore

        def check():
            if self.down:
                raise ConnectionError("valkey is down")

        def hsetnx(_, key, field, value):
            check()
            h = self.hashes.setdefault(key, {})
            if field in h:
                return False
            h[field] = value
            return True

        def hset(_, key, field, value):
            check()
            self.hashes.setdefault(key, {})[field] = value

        def hget(_, key, field):
            check()
            return self.hashes.get(key, {}).get(field)

        monkeypatch.setattr(AutoKeyStore, "_hsetnx", hsetnx)
        monkeypatch.setattr(AutoKeyStore, "_hset", hset)
        monkeypatch.setattr(AutoKeyStore, "_hget", hget)
        return self


@pytest.fixture
def auto(monkeypatch, valkey):
    monkeypatch.setenv(MODE_ENV, "auto")
    return FakeKeyHash().install(monkeypatch)


def the_key(keys):
    [h] = keys.hashes.values()
    return h


def test_auto_needs_no_setup_and_signs_the_shipped_rules_on_first_start(auto, valkey):
    iface, proto, store = build([hk_status()])
    assert proto.ruleset.version == 1 and proto.rules_source == "original" and proto.rules_signed
    assert apids(read_all(iface)) == [2]
    assert store.active is not None and store.active_signature  # saved, signed
    h = the_key(auto)
    assert len(bytes.fromhex(h["key"])) == 32 and h["bootstrapped"] == "1" and h["created_at"]
    [boot] = valkey.audit("SIGNING_BOOTSTRAP")
    assert boot["ok"] == "true" and "trusted once" in boot["detail"]
    summary = firewall(iface)["rules_signing"]
    assert (summary["mode"], summary["key_source"], summary["bootstrapped"]) == ("auto", "valkey", True)
    assert h["key"] not in json.dumps(firewall(iface), default=str)


def test_auto_adopts_an_existing_unsigned_active_file_once(auto, monkeypatch):
    """Upgrading from signing off: the rules already applied are kept, not refused."""
    monkeypatch.setenv(MODE_ENV, "off")
    iface, _, store = build()
    store.pending = V2
    iface.protocol_cmd("RELOAD_RULES", read_write="READ")
    assert store.active_signature is None and not auto.hashes
    monkeypatch.setenv(MODE_ENV, "auto")
    iface, proto = restart(store, [hk_status()])
    assert proto.ruleset.version == 2 and proto.rules_source == "active" and proto.rules_signed
    assert store.active_signature and apids(read_all(iface)) == [2]


def test_after_bootstrap_auto_refuses_a_file_changed_in_the_bucket(auto):
    _, _, store = build()
    store.active = V3  # changed with the bucket's credentials, old signature kept
    _, proto = restart(store, [hk_status()])
    assert proto.ruleset.version == -1 and "failed its signature check" in proto.rules_error
    store.active_signature = None
    _, proto = restart(store)
    assert proto.ruleset.version == -1  # an unsigned file is refused too: no second bootstrap


def test_auto_keeps_the_same_key_across_restarts_and_applies(auto):
    iface, _proto, store = build()
    key = the_key(auto)["key"]
    store.pending = V2
    iface.protocol_cmd("RELOAD_RULES", read_write="READ")
    _, restarted = restart(store)
    assert restarted.ruleset.version == 2 and restarted.rules_signed and the_key(auto)["key"] == key


def test_auto_with_valkey_down_fails_closed_and_says_why(auto):
    auto.down = True
    iface, proto, store = build([hk_status()])
    assert proto.ruleset.version == -1 and read_all(iface) == []
    assert "could not get the auto signing key from Valkey" in proto.rules_error
    assert store.active is None


def test_two_processes_starting_together_share_one_key(auto):
    _, a, _ = build()
    _, b, _ = build()
    assert len(auto.hashes) == 1 and a.signer._key == b.signer._key


def test_an_apply_before_any_load_also_bootstraps(auto):
    iface, proto, store = build(connect=False)
    store.pending = V2
    iface.protocol_cmd("RELOAD_RULES", read_write="READ")
    assert proto.ruleset.version == 2 and store.active_signature
    assert the_key(auto)["bootstrapped"] == "1"
