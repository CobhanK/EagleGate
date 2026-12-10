"""Flood protection for the quarantine (decision C21): a flood of rejected
packets must neither bury the evidence of a real attack nor turn into a flood
of Valkey writes and log lines.

  1. Budgets. Rejections are grouped by (stream, stage, rule, APID or layer).
     Each group stores at most quarantine_budget_per_window entries in full per
     quarantine_budget_window_seconds. The rest are only counted; when the
     window ends, ONE summary entry records how many, when, and the commonest
     payload hashes. Logging follows the same budget. An attacker therefore
     can't crowd out other rules' entries, and a flood costs one write per
     window instead of one per packet.
  2. The critical stream. Security rejections are written to their own capped
     stream (quarantine_critical_max_entries), so a flood of ordinary denials
     can't evict them: authenticity, sequence (replay) and text (injection)
     rules, the SDLS layer's rejections (MAC, anti-replay, counter reuse), and
     any DENY rule marked "severity": "critical".
  3. Deduplication (quarantine_dedup, off by default; an operator setting).
     An identical rejected packet (same group, same SHA-256) is stored once per
     window; repeats are counted in the summary. Only distinct packets then use
     the budget.

The firewall's decisions and counters never depend on any of this: every
packet is still judged, counted (REJECTED etc.) and fed to the spike warning.
Only what is STORED and LOGGED is limited.
"""
from collections import Counter

from eaglegate_spike import is_critical

DEFAULTS = {
    "quarantine_budget_per_window": 20,       # full entries per group per window; 0 = no limit
    "quarantine_budget_window_seconds": 60,
    "quarantine_dedup": False,
}  # quarantine_critical_max_entries is a retention setting (eaglegate_quarantine.RETENTION_DEFAULTS)
STORE, DUPLICATE, SUPPRESSED = "store", "duplicate", "suppressed"
PROTECTED_RULE_TYPES = frozenset({"authenticity", "sequence", "text"})
MAX_GROUPS = 4096        # memory bound; more groups than this share one overflow group
MAX_HASHES = 256         # distinct payload hashes remembered per group per window
TOP_HASHES = 3
OVERFLOW = ("overflow", "", "", "")


def is_protected(verdict):
    """Rejections kept in the critical stream."""
    return (getattr(verdict, "severity", "normal") == "critical" or is_critical(verdict)
            or verdict.rule_type in PROTECTED_RULE_TYPES)


class _Group:
    __slots__ = (
        "duplicates",
        "first",
        "hashes",
        "last",
        "repeats",
        "sample",
        "start",
        "stored",
        "suppressed",
    )

    def __init__(self, start):
        self.start = start
        self.stored = self.suppressed = self.duplicates = 0
        self.hashes = set()      # payloads stored or seen this window (dedup)
        self.repeats = Counter()  # payload hash -> count, for what was NOT stored
        self.first = self.last = None
        self.sample = None       # the first not-stored rejection's details, for the summary


class RejectionBudget:
    def __init__(self):
        self.groups = {}
        self.finished = []       # summaries of windows that ended, waiting to be written
        self.suppressed = 0      # totals since the interface started
        self.duplicates = 0

    @staticmethod
    def key(stream, verdict, apid):
        return (stream, verdict.stage, verdict.rule_id or "", apid or verdict.layer or "")

    def admit(self, key, digest, settings, now, time_text, sample):
        """STORE, DUPLICATE or SUPPRESSED for one rejection. `sample`: a dict
        describing it (stage, rule_id, apid, reason, ...) for a later summary."""
        per = int(settings.get("quarantine_budget_per_window", DEFAULTS["quarantine_budget_per_window"]))
        window = max(1, int(settings.get("quarantine_budget_window_seconds",
                                         DEFAULTS["quarantine_budget_window_seconds"])))
        dedup = bool(settings.get("quarantine_dedup", DEFAULTS["quarantine_dedup"]))
        if key not in self.groups and len(self.groups) >= MAX_GROUPS:
            key = OVERFLOW
        group = self.groups.get(key)
        if group is not None and now - group.start >= window:
            self._finish(key, group, window)
            group = None
        if group is None:
            group = self.groups[key] = _Group(now)
        if dedup and digest in group.hashes:
            decision = DUPLICATE
        elif per > 0 and group.stored >= per:
            decision = SUPPRESSED
        else:
            group.stored += 1
            if len(group.hashes) < MAX_HASHES:
                group.hashes.add(digest)
            return STORE
        if decision == DUPLICATE:
            group.duplicates += 1
            self.duplicates += 1
        else:
            group.suppressed += 1
            self.suppressed += 1
            if dedup and len(group.hashes) < MAX_HASHES:
                group.hashes.add(digest)
        if digest in group.repeats or len(group.repeats) < MAX_HASHES:
            group.repeats[digest] += 1
        group.first = group.first or time_text
        group.last = time_text
        if group.sample is None:
            group.sample = sample
        return decision

    def due(self, settings, now, force=False):
        """Summaries of every window that has ended (all of them when force)."""
        window = max(1, int(settings.get("quarantine_budget_window_seconds",
                                         DEFAULTS["quarantine_budget_window_seconds"])))
        for key, group in list(self.groups.items()):
            if force or now - group.start >= window:
                self._finish(key, group, window)
        finished, self.finished = self.finished, []
        return finished

    def _finish(self, key, group, window):
        del self.groups[key]
        if not (group.suppressed or group.duplicates):
            return
        stream, stage, rule_id, apid_or_layer = key
        self.finished.append({
            "stream": stream, "stage": stage, "rule_id": rule_id, "group": apid_or_layer,
            "stored": group.stored, "suppressed": group.suppressed, "duplicates": group.duplicates,
            "first_time": group.first, "last_time": group.last, "window_seconds": window,
            "top": [[digest[:16], count] for digest, count in group.repeats.most_common(TOP_HASHES)],
            "sample": group.sample or {},
        })

    def describe(self):
        return {"suppressed": self.suppressed, "duplicates": self.duplicates, "groups": len(self.groups)}


def summary_reason(summary):
    """One line for the summary entry, logs and FIREWALL_RECENT."""
    parts = []
    if summary["suppressed"]:
        parts.append(f"{summary['suppressed']} more not stored (budget: {summary['stored']} stored)")
    if summary["duplicates"]:
        parts.append(f"{summary['duplicates']} identical repeats")
    who = summary["rule_id"] or summary["stage"]
    where = f" {summary['group']}" if summary["group"] else ""
    return (f"flood summary for {who}{where} over {summary['window_seconds']} s: " + "; ".join(parts)
            + f" (first {summary['first_time']}, last {summary['last_time']})")
