"""Flood protection for the quarantine (decision C21): per-group budgets with
summaries, a protected critical stream, and optional deduplication. A flood of
rejected packets must not bury a real attack, nor turn into a flood of writes
and log lines; the firewall's decisions and counters never change."""
import json

import pytest
from conftest import ccsds, hk_status, rules_json, status_3
from eaglegate_budget import (
    DUPLICATE,
    MAX_GROUPS,
    STORE,
    SUPPRESSED,
    RejectionBudget,
    is_protected,
)
from eaglegate_rules_error import RulesError
from eaglegate_rules_parser import parse_rules
from eaglegate_verdict import RULE, Verdict
from fake_store import FakeStore
from test_firewall_protocol import apids, build, read_all

ALLOW_HK = {"id": "allow-hk", "action": "ALLOW", "match": {"apid": [2]}}


def flood_rules(**settings):
    # The first-packet rule would untrust the connection at the first denial; these
    # tests are about what the quarantine stores while the link keeps being judged
    return rules_json([ALLOW_HK], settings={"untrust_on_first_packet_reject": False, **settings})


def stored(valkey, stream="QUARANTINE__EAGLEGATE_INT"):
    return valkey.stream(stream)


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def firewall(rules, chunks=()):
    iface, fw, store = build(rules=rules, connect=False)
    fw.clock = Clock()
    iface.chunks = list(chunks)
    iface.connect()
    return iface, fw, store


# ---- 1. budgets ----------------------------------------------------------------------

def test_a_flood_is_stored_up_to_the_budget_then_counted_and_summarized(valkey, log):
    flood = b"".join(ccsds(0x003, seq=i, payload=bytes([i % 256, 1])) for i in range(30))
    iface, fw, _ = firewall(flood_rules(quarantine_budget_per_window=5), [flood + hk_status()])
    assert apids(read_all(iface)) == [2]
    assert fw.rejected == 30                                  # decisions and counters: every packet
    assert len(stored(valkey)) == 5                           # storage: the budget
    assert fw.status_items()["SUPPRESSED"] == 25
    assert len([m for m in log if m[0] == "WARN" and "rejected" in m[1]]) == 5  # logging too
    assert fw.tick_budget() == 0                              # the window hasn't ended
    fw.clock.now += 60
    assert fw.tick_budget() == 1
    [summary] = [e for e in stored(valkey) if e.get("kind") == "summary"]
    assert (summary["suppressed"], summary["stored"], summary["duplicates"]) == (25, 5, 0)
    assert summary["releasable"] == "false" and summary["bytes"] == b"" and summary["apid"] == "0x003"
    assert "flood summary for DEFAULT 0x003 over 60 s: 25 more not stored" in summary["reason"]
    assert json.loads(summary["top_payloads"])[0][1] >= 1
    assert any("flood summary" in m[1] for m in log if m[0] == "WARN")
    assert fw.recent[-1]["kind"] == "summary"                 # the widget shows it too


def test_each_rule_and_apid_has_its_own_budget(valkey):
    """A flood on one APID can't use up another APID's (or rule's) budget."""
    flood = b"".join(ccsds(0x003, seq=i) for i in range(50))
    iface, _fw, _ = firewall(flood_rules(quarantine_budget_per_window=3), [flood + ccsds(0x004) + ccsds(0x005)])
    read_all(iface)
    apids_stored = [e["apid"] for e in stored(valkey)]
    assert apids_stored.count("0x003") == 3 and "0x004" in apids_stored and "0x005" in apids_stored


def test_the_budget_starts_again_each_window(valkey):
    iface, fw, _ = firewall(flood_rules(quarantine_budget_per_window=2),
                            [b"".join(ccsds(0x003, seq=i) for i in range(5))])
    read_all(iface)
    fw.clock.now += 61
    iface.chunks = [b"".join(ccsds(0x003, seq=i) for i in range(5, 10))]
    read_all(iface)
    packets = [e for e in stored(valkey) if e.get("kind") != "summary"]
    assert len(packets) == 4 and fw.budget.suppressed == 6
    assert len([e for e in stored(valkey) if e.get("kind") == "summary"]) == 1  # the first window's


def test_a_budget_of_zero_stores_everything(valkey):
    iface, fw, _ = firewall(flood_rules(quarantine_budget_per_window=0),
                            [b"".join(ccsds(0x003, seq=i) for i in range(40))])
    read_all(iface)
    assert len(stored(valkey)) == 40 and fw.status_items()["SUPPRESSED"] == 0


def test_groups_are_bounded_in_memory():
    budget = RejectionBudget()
    verdict = Verdict(action="DENY", stage=RULE, rule_id="r")
    settings = {"quarantine_budget_per_window": 1}
    for apid in range(MAX_GROUPS + 50):
        budget.admit(RejectionBudget.key("quarantine", verdict, f"0x{apid:04X}"), "h", settings, 0, "t", {})
    assert len(budget.groups) == MAX_GROUPS + 1  # the overflow group takes the rest
    assert budget.admit(RejectionBudget.key("quarantine", verdict, "0xFFFF"), "h2", settings, 0, "t", {}) \
        == SUPPRESSED


# ---- 2. the protected critical stream ---------------------------------------------------

AUTH_KEY = "11" * 32


def auth_rules(**settings):
    return rules_json([
        {"id": "auth-hk", "type": "authenticity", "action": "DENY", "match": {"apid": [2]},
         "params": {"key_env": "EAGLEGATE_AUTH_KEY"}},
        ALLOW_HK,
    ], settings={"untrust_on_first_packet_reject": False, **settings})


def test_a_real_attack_survives_a_flood_of_ordinary_denials(valkey, monkeypatch):
    monkeypatch.setenv("EAGLEGATE_AUTH_KEY", AUTH_KEY)
    forged = hk_status()  # no valid MAC: the authenticity rule denies it
    flood = b"".join(ccsds(0x100 + (i % 200), seq=i) for i in range(2000))
    iface, fw, _ = firewall(auth_rules(quarantine_budget_per_window=0), [forged + flood])
    read_all(iface)
    [critical] = stored(valkey, "QUARANTINE_CRITICAL__EAGLEGATE_INT")
    assert critical["rule_id"] == "auth-hk" and critical["severity"] == "critical"
    assert len(stored(valkey)) == 2000                         # the flood went elsewhere
    streams = {stream: maxlen for stream, _, maxlen in valkey.entries}
    assert streams["DEFAULT__EAGLEGATE__QUARANTINE_CRITICAL__EAGLEGATE_INT"] == 10000  # its own cap
    assert fw.status_items()["CRITICAL_STORED"] == 1


def test_a_rule_marked_critical_goes_to_the_protected_stream(valkey):
    rules = rules_json([{"id": "deny-3", "action": "DENY", "severity": "critical", "match": {"apid": [3]}},
                        ALLOW_HK], settings={"untrust_on_first_packet_reject": False})
    iface, _fw, _ = firewall(rules, [status_3()])
    read_all(iface)
    [entry] = stored(valkey, "QUARANTINE_CRITICAL__EAGLEGATE_INT")
    assert entry["rule_id"] == "deny-3" and entry["releasable"] == "false"
    assert stored(valkey) == []


def test_critical_rejections_have_their_own_budget(valkey, monkeypatch):
    """Flooding a critical rule can't use more than its own budget either."""
    monkeypatch.setenv("EAGLEGATE_AUTH_KEY", AUTH_KEY)
    forged = b"".join(hk_status(seq=i) for i in range(30))
    iface, _fw, _ = firewall(auth_rules(quarantine_budget_per_window=4), [forged + status_3()])
    read_all(iface)
    assert len(stored(valkey, "QUARANTINE_CRITICAL__EAGLEGATE_INT")) == 4
    assert [e["apid"] for e in stored(valkey)] == ["0x003"]   # other rules unaffected


@pytest.mark.parametrize("rule, message", [
    ({"id": "a", "action": "ALLOW", "severity": "critical", "match": {}}, "only applies to DENY"),
    ({"id": "a", "action": "DENY", "severity": "high", "match": {}}, "severity must be one of"),
])
def test_severity_is_checked(rule, message):
    with pytest.raises(RulesError, match=message):
        parse_rules(rules_json([rule]))


def test_which_rejections_are_protected():
    assert is_protected(Verdict(action="DENY", stage=RULE, rule_type="sequence"))
    assert is_protected(Verdict(action="DENY", stage=RULE, rule_type="text"))
    assert is_protected(Verdict(action="DENY", stage="LINK", layer="sdls"))
    assert is_protected(Verdict(action="DENY", stage=RULE, rule_type="match", severity="critical"))
    assert not is_protected(Verdict(action="DENY", stage=RULE, rule_type="match"))
    assert not is_protected(Verdict(action="DENY", stage="LINK", layer="frame"))


# ---- 4. deduplication (an operator setting, off by default) ------------------------------

def same_packets(n):
    return b"".join(ccsds(0x003, seq=0, payload=b"\xAA\xBB") for _ in range(n))


def test_dedup_off_by_default_repeats_use_the_budget(valkey):
    iface, fw, _ = firewall(flood_rules(quarantine_budget_per_window=3), [same_packets(10)])
    read_all(iface)
    assert len(stored(valkey)) == 3 and fw.budget.suppressed == 7 and fw.budget.duplicates == 0


def test_dedup_on_stores_each_distinct_packet_once(valkey):
    distinct = b"".join(ccsds(0x003, seq=i, payload=bytes([i])) for i in range(3))
    iface, fw, _ = firewall(flood_rules(quarantine_budget_per_window=5, quarantine_dedup=True),
                            [same_packets(10) + distinct])
    read_all(iface)
    assert len(stored(valkey)) == 4                           # 1 repeated + 3 distinct
    assert fw.status_items()["DUPLICATES"] == 9 and fw.budget.suppressed == 0
    fw.clock.now += 60
    fw.tick_budget()
    [summary] = [e for e in stored(valkey) if e.get("kind") == "summary"]
    assert summary["duplicates"] == 9 and "9 identical repeats" in summary["reason"]
    [[digest, count]] = json.loads(summary["top_payloads"])
    assert count == 9 and len(digest) == 16


def test_dedup_decision_per_group():
    budget = RejectionBudget()
    settings = {"quarantine_budget_per_window": 10, "quarantine_dedup": True}
    verdict = Verdict(action="DENY", stage=RULE, rule_id="r")
    a = RejectionBudget.key("quarantine", verdict, "0x003")
    b = RejectionBudget.key("quarantine", verdict, "0x004")
    assert budget.admit(a, "same", settings, 0, "t", {}) == STORE
    assert budget.admit(a, "same", settings, 1, "t", {}) == DUPLICATE
    assert budget.admit(b, "same", settings, 1, "t", {}) == STORE  # another APID: its own window


def test_dedup_and_budgets_are_settings_with_defaults():
    ruleset = parse_rules(flood_rules())
    s = ruleset.settings
    assert (s["quarantine_budget_per_window"], s["quarantine_budget_window_seconds"], s["quarantine_dedup"],
            s["quarantine_critical_max_entries"]) == (20, 60, False, 10000)
    with pytest.raises(RulesError, match="quarantine_dedup must be true or false"):
        parse_rules(flood_rules(quarantine_dedup="yes"))


# ---- the review tool shows it ------------------------------------------------------------

def test_the_review_tool_lists_the_critical_stream_and_summaries(valkey):
    import os
    import sys

    from conftest import ROOT
    sys.path.insert(0, os.path.join(ROOT, "microservices", "EAGLEGATE_QUARANTINE"))
    import eaglegate_quarantine_review as review

    iface, fw, _ = firewall(flood_rules(quarantine_budget_per_window=1),
                            [b"".join(ccsds(0x003, seq=i) for i in range(4))])
    read_all(iface)
    fw.clock.now += 60
    fw.tick_budget()
    store = FakeStore()
    for stream, fields, _ in valkey.entries:
        store.xadd(stream, fields)
    k = review.keys("DEFAULT", "EAGLEGATE_INT")
    query = review.list_query({"stream": "quarantine"})
    entries = review.list_entries(store, k, query)["entries"]
    summary = next(e for e in entries if e["kind"] == "summary")
    assert (summary["suppressed"], summary["stored"], summary["releasable"]) == (3, 1, False)
    assert review.list_query({"stream": "critical"})["stream"] == "critical"
    assert review.export_pcap([summary]) == review.export_pcap([])  # no packet in a summary
