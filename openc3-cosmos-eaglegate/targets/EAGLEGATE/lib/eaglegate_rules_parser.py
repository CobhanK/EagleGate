"""Turn the text of firewall_rules.json into a Ruleset, or raise RulesError.

Validation is strict: in a firewall, a silently ignored typo can mean
"match everything". Every unknown key or bad value is an error.

Rules file format (JSON):
{
  "version": 3,                       # required int, bump on every change
  "description": "...",               # optional
  "default_action": "DENY",           # required: ALLOW or DENY when no rule fires
  "settings": {                       # optional; see SETTINGS_SCHEMA for each key and default
    "untrust_on_first_packet_reject": true
  },
  "rules": [                          # checked top to bottom, FIRST RULE THAT FIRES WINS
    {
      "id": "allow-housekeeping",     # required, unique
      "type": "match",                # optional, default "match"; see RULE_TYPES below
      "action": "ALLOW",              # required: ALLOW or DENY (check types: DENY only)
      "enabled": true,                # optional, default true
      "monitor": false,               # optional, DENY rules only: true = record a would-be
                                      # denial and let the rules below decide (rollout)
      "severity": "normal",           # optional, DENY rules only: "critical" = its rejections go
                                      # to the protected critical quarantine stream (decision C21)
      "description": "...",           # optional
      "match": {                      # required; which packets the rule applies to.
        "apid": [2, "0x003"],               # ALL listed conditions must hold
        "apid_range": ["0x100", "0x1FF"],   # inclusive
        "packet_type": "TLM",               # TLM or CMD
        "sec_hdr": true,                    # secondary header flag
        "min_length": 7,                    # total packet bytes, inclusive
        "max_length": 512,
        "bytes": [{"offset": 6, "mask": "0x80", "value": "0x80"}], # (data[offset] & mask) == value
        "link": {"vcid": [4, 5]}            # only with an extension, see below
      },
      "params": { ... }               # tunable settings of the rule type, documented
    }                                 # on each class in eaglegate_rule_types.py
  ]
}
Integers may be JSON numbers or strings like "0x1FF".

Extensions (eaglegate_extensions.py): a protocol placed in front of the firewall
on the same interface may own one more top-level section (e.g. "link" for the
eaglegate-sdls plugin) and provide the keys allowed under "match.link". Pass
them as parse_rules(text, extensions); without them such a file is refused.

Put check rules (range, sequence, rate, authenticity) ABOVE the ALLOW rules
for the same packets, or the ALLOW decides first and the check never runs.
"""
import hashlib
import json

from eaglegate_extensions import link_keys_of, not_loaded_hint
from eaglegate_match import MATCH_RULES, MATCH_SCHEMA, Match
from eaglegate_rule import MatchRule
from eaglegate_rule_types import AuthenticityRule, RangeRule, RateRule, SequenceRule, TextRule
from eaglegate_text import ENCODINGS, FORMULA_START, SHELL_AND_MARKUP, TEXT_PROFILES
from eaglegate_rules_error import RulesError
from eaglegate_ruleset import DEFAULT_SETTINGS, Ruleset
from eaglegate_validate import no_unknown_keys, require, to_int, to_number

RULE_TYPES = {cls.TYPE: cls for cls in (MatchRule, RangeRule, SequenceRule, RateRule, AuthenticityRule, TextRule)}
ACTIONS = ("ALLOW", "DENY")
TOP_LEVEL_KEYS = {"version", "description", "default_action", "settings", "rules"}
RULE_KEYS = {"id", "type", "action", "enabled", "monitor", "severity", "description", "match", "params"}
SEVERITIES = ("normal", "critical")
MAX_RULES = 500          # bounds the work done per packet

# The "settings" object: firewall behaviour an admin may change. Defaults in
# eaglegate_ruleset.DEFAULT_SETTINGS.
SETTINGS_SCHEMA = {
    "untrust_on_first_packet_reject": {
        "type": "bool", "default": DEFAULT_SETTINGS["untrust_on_first_packet_reject"],
        "title": "Distrust the connection if its first packet is rejected",
        "help": "on: if the first packet of a connection is rejected, every later byte is discarded "
                "until the interface reconnects or an admin restores trust (a sender that starts wrong "
                "is probably not the spacecraft). off: each packet is judged on its own. Turn it off "
                "behind an extension that already checks the sender, such as the SDLS frame layer",
    },
    # Spike warning (eaglegate_spike.py; decision C11)
    "enforcement": {
        "type": "enum", "values": ["enforce", "monitor"], "default": DEFAULT_SETTINGS["enforcement"],
        "title": "Enforcement",
        "value_help": {"enforce": "denied packets are withheld",
                       "monitor": "nothing is withheld; would-be denials are only recorded"},
        "help": "monitor: try a new rule set without losing telemetry. Every packet the rules would "
                "deny is delivered, quarantined (not releasable) and counted as MONITORED, and "
                "FIREWALL_STATUS ENFORCEMENT turns yellow. The hardcoded structural check and an "
                "extension's own checks still apply. A single rule can be monitored with \"monitor\": true",
    },
    # Retention (eaglegate_quarantine.py; decision C14)
    "quarantine_max_entries": {
        "type": "int", "min": 100, "max": 100000, "default": DEFAULT_SETTINGS["quarantine_max_entries"],
        "title": "Quarantine: rule denials kept",
        "help": "newest entries kept in the framed (releasable) stream; each holds the whole packet "
                "(up to the size ceiling), so 100000 can take about 100 MB of Valkey memory",
    },
    "quarantine_raw_max_entries": {
        "type": "int", "min": 100, "max": 100000, "default": DEFAULT_SETTINGS["quarantine_raw_max_entries"],
        "title": "Quarantine: raw and link rejections kept",
        "help": "newest entries kept in the raw stream (bad headers, untrusted connections, link layer)",
    },
    "quarantine_raw_capture_bytes": {
        "type": "int", "min": 256, "max": 65536, "default": DEFAULT_SETTINGS["quarantine_raw_capture_bytes"],
        "title": "Quarantine: bytes kept per raw entry",
        "help": "also the evidence kept per untrusted connection",
    },
    "quarantine_max_age_days": {
        "type": "int", "min": 0, "max": 3650, "default": DEFAULT_SETTINGS["quarantine_max_age_days"],
        "title": "Quarantine: maximum age (days)",
        "help": "0 = no age limit (only the counts above). Older entries are dropped about once a minute",
    },
    "audit_max_entries": {
        "type": "int", "min": 1000, "max": 1000000, "default": DEFAULT_SETTINGS["audit_max_entries"],
        "title": "Audit log entries kept",
        "help": "admin actions, rule changes, releases, reviews, exports and spikes; never trimmed by age",
    },
    "quarantine_critical_max_entries": {
        "type": "int", "min": 100, "max": 1000000, "default": DEFAULT_SETTINGS["quarantine_critical_max_entries"],
        "title": "Quarantine: critical rejections kept",
        "help": "the protected stream for security rejections (authenticity, sequence, text, SDLS layer, and "
                "rules with severity critical), so a flood of ordinary denials can't evict them",
    },
    "quarantine_budget_per_window": {
        "type": "int", "min": 0, "max": 100000, "default": DEFAULT_SETTINGS["quarantine_budget_per_window"],
        "title": "Flood budget: entries stored per rule, APID and window",
        "help": "each kind of rejection (stream, stage, rule, APID or layer) is stored in full this many times "
                "per window; the rest are only counted and summarized in one entry when the window ends. "
                "Logging follows the same budget. 0 = store every rejection (no flood protection)",
    },
    "quarantine_budget_window_seconds": {
        "type": "int", "min": 1, "max": 3600, "default": DEFAULT_SETTINGS["quarantine_budget_window_seconds"],
        "title": "Flood budget window (seconds)",
        "help": "how long a budget lasts; one summary entry per kind of rejection and window",
    },
    "quarantine_dedup": {
        "type": "bool", "default": DEFAULT_SETTINGS["quarantine_dedup"],
        "title": "Store identical rejected packets once per window",
        "help": "deduplicate: a packet identical to one already seen in the window (same rule, APID and bytes) "
                "is only counted, and the summary lists the commonest repeats. Off by default: every distinct "
                "and repeated packet counts against the budget",
    },
    "spike_detection": {
        "type": "bool", "default": DEFAULT_SETTINGS["spike_detection"],
        "title": "Warn when rejections spike",
        "help": "compares each window's rejections with what is normal for this link and sets "
                "FIREWALL_STATUS SPIKE_STATE: ELEVATED (yellow, a COSMOS notification) or SPIKE "
                "(red, a COSMOS alert that must be acknowledged)",
    },
    "spike_window_seconds": {
        "type": "int", "min": 2, "max": 300, "default": DEFAULT_SETTINGS["spike_window_seconds"],
        "title": "Spike window (seconds)",
        "help": "rejections are counted per window of this length",
    },
    "spike_ceiling": {
        "type": "int", "min": 1, "max": 1000000, "default": DEFAULT_SETTINGS["spike_ceiling"],
        "title": "Spike ceiling (rejections per window)",
        "help": "this many rejections in one window is always a SPIKE, whatever is normal",
    },
    "spike_elevated_p": {
        "type": "number", "min_exclusive": 0, "max": 0.5, "default": DEFAULT_SETTINGS["spike_elevated_p"],
        "title": "ELEVATED when a window is less likely than",
        "help": "probability of so many rejections in a normal window (Poisson); smaller = fewer warnings",
    },
    "spike_p": {
        "type": "number", "min_exclusive": 0, "max": 0.5, "default": DEFAULT_SETTINGS["spike_p"],
        "title": "SPIKE when a window is less likely than",
        "help": "must be smaller than the ELEVATED probability",
    },
    "spike_max_fraction": {
        "type": "number", "min_exclusive": 0, "max": 1, "default": DEFAULT_SETTINGS["spike_max_fraction"],
        "title": "ELEVATED when this share of packets is rejected",
        "help": "0..1, counted once a window has at least 10 packets",
    },
    "spike_critical_count": {
        "type": "int", "min": 1, "max": 1000000, "default": DEFAULT_SETTINGS["spike_critical_count"],
        "title": "ELEVATED after this many security failures in a window",
        "help": "authenticity or sequence rule rejections, and SDLS MAC, anti-replay or SPI rejections",
    },
    "spike_clear_windows": {
        "type": "int", "min": 1, "max": 100, "default": DEFAULT_SETTINGS["spike_clear_windows"],
        "title": "Calm windows before the warning clears",
        "help": "a raised state falls only after this many calmer windows in a row",
    },
}


def parse_rules(text, extensions=None):
    """Validate rules text (str or bytes) and return a Ruleset.
    extensions: {section: Extension} running on this interface
    (eaglegate_extensions.collect_extensions); each one parses its own section."""
    extensions = extensions or {}
    if isinstance(text, bytes):
        text = text.decode("utf-8")
    sha256 = hashlib.sha256(text.encode("utf-8")).hexdigest()
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as error:
        raise RulesError(f"not valid JSON: {error}") from None

    require(isinstance(doc, dict), "top level must be a JSON object")
    unknown = sorted(set(doc) - TOP_LEVEL_KEYS - set(extensions))
    require(not unknown, f"top level: unknown key(s) {unknown}; allowed: {sorted(TOP_LEVEL_KEYS | set(extensions))}."
            + not_loaded_hint(unknown[0] if unknown else "", extensions))
    version = doc.get("version")
    require(isinstance(version, int) and not isinstance(version, bool) and version >= 0,
            "'version' must be a non-negative integer")
    default_action = _action(doc.get("default_action"), ACTIONS, "'default_action'")
    raw_rules = doc.get("rules")
    require(isinstance(raw_rules, list), "'rules' must be a list")
    require(len(raw_rules) <= MAX_RULES, f"too many rules ({len(raw_rules)} > {MAX_RULES})")
    settings = _parse_settings(doc.get("settings", {}))

    # Each extension parses its section even when the file has none (raw None),
    # so it can apply its own defaults
    sections = {}
    for section, extension in sorted(extensions.items()):
        try:
            sections[section] = extension.parse(doc.get(section), section)
        except RulesError:
            raise
        except Exception as error:  # a bug in an extension must not look like valid rules
            raise RulesError(f"extension '{extension.name}' failed to parse '{section}': {error}") from None

    link_keys = link_keys_of(extensions)
    rules = []
    seen_ids = set()
    for index, raw in enumerate(raw_rules):
        rule_id, rule = _parse_rule(raw, f"rules[{index}]", link_keys)
        require(rule_id not in seen_ids, f"duplicate rule '{rule_id}'")
        seen_ids.add(rule_id)
        if rule is not None:
            rules.append(rule)

    return Ruleset(version=version, default_action=default_action, rules=rules, sha256=sha256,
                   settings=settings, extensions=sections)


def _parse_settings(raw):
    require(isinstance(raw, dict), "'settings' must be an object")
    no_unknown_keys(raw, SETTINGS_SCHEMA, "settings")
    settings = dict(DEFAULT_SETTINGS)
    for key, value in raw.items():
        settings[key] = _setting(SETTINGS_SCHEMA[key], value, f"settings.{key}")
    require(settings["spike_p"] < settings["spike_elevated_p"],
            "settings.spike_p must be smaller than settings.spike_elevated_p")
    return settings


def _setting(spec, value, where):
    """One settings value, checked against its SETTINGS_SCHEMA entry."""
    if spec["type"] == "bool":
        require(isinstance(value, bool), f"{where} must be true or false")
        return value
    if spec["type"] == "enum":
        require(value in spec["values"], f"{where} must be one of {spec['values']}, got {value!r}")
        return value
    if spec["type"] == "int":
        return to_int(value, where, spec["min"], spec["max"])
    value = to_number(value, where)
    if "min_exclusive" in spec:
        require(value > spec["min_exclusive"], f"{where} must be greater than {spec['min_exclusive']}")
    if "min" in spec:
        require(value >= spec["min"], f"{where} must be at least {spec['min']}")
    require(value <= spec["max"], f"{where} must be at most {spec['max']}")
    return value


def _parse_rule(raw, where, link_keys=None):
    """Return (rule_id, Rule) for one entry of the "rules" list; Rule is None if disabled.
    A disabled rule's param VALUES are not checked (so, for example, a disabled
    authenticity rule does not need its key); everything else is."""
    require(isinstance(raw, dict), f"{where} must be an object")
    no_unknown_keys(raw, RULE_KEYS, where)
    rule_id = raw.get("id")
    require(isinstance(rule_id, str) and rule_id.strip(), f"{where}.id must be a non-empty string")
    where = f"rule '{rule_id}'"

    rule_type = raw.get("type", "match")
    require(rule_type in RULE_TYPES, f"{where}.type must be one of {list(RULE_TYPES)}, got {rule_type!r}")
    rule_class = RULE_TYPES[rule_type]
    action = _action(raw.get("action"), rule_class.ACTIONS, f"{where}.action")

    enabled = raw.get("enabled", True)
    require(isinstance(enabled, bool), f"{where}.enabled must be true or false")
    monitor = raw.get("monitor", False)
    require(isinstance(monitor, bool), f"{where}.monitor must be true or false")
    require(not monitor or action == "DENY", f"{where}.monitor only applies to DENY rules")
    severity = raw.get("severity", "normal")
    require(severity in SEVERITIES, f"{where}.severity must be one of {list(SEVERITIES)}")
    require(severity == "normal" or action == "DENY", f"{where}.severity only applies to DENY rules")
    description = raw.get("description", "")
    require(isinstance(description, str), f"{where}.description must be a string")
    require("match" in raw, f"{where} is missing 'match' (use {{}} to match everything)")
    match = Match.parse(raw["match"], f"{where}.match", link_keys)

    params = raw.get("params", {})
    require(isinstance(params, dict), f"{where}.params must be an object")
    no_unknown_keys(params, rule_class.PARAM_KEYS, f"{where}.params")
    if not enabled:
        return rule_id, None

    settings = rule_class.parse_params(params, f"{where}.params")
    return rule_id, rule_class(id=rule_id, action=action, match=match, description=description, monitor=monitor,
                               severity=severity, **settings)


def _action(value, allowed, where):
    require(value in allowed, f"{where} must be one of {list(allowed)}, got {value!r}")
    return value


def rules_schema():
    """What a valid rules file may contain, as plain data for the rules editor page.
    Built from the same constants parse_rules() checks against; parse_rules()
    stays the authority (the page only uses this to build forms and warn early).
    Extension sections are not in here: each interface reports its own in
    interface_details (firewall.extensions), since they depend on its protocols."""
    return {
        "top_level_keys": sorted(TOP_LEVEL_KEYS),
        "settings": SETTINGS_SCHEMA,
        "rule_keys": sorted(RULE_KEYS),
        "actions": list(ACTIONS),
        "severities": list(SEVERITIES),
        "max_rules": MAX_RULES,
        "match": {"keys": MATCH_SCHEMA, "rules": MATCH_RULES},
        # What the text rule's profiles allow, for the editor's preview and sample check
        "text": {"encodings": list(ENCODINGS), "profiles": TEXT_PROFILES,
                 "formula_start": FORMULA_START, "shell_and_markup": SHELL_AND_MARKUP},
        "rule_types": {
            name: {
                "description": (cls.__doc__ or "").strip().splitlines()[0],
                "actions": list(cls.ACTIONS),
                "params": cls.PARAM_SCHEMA,
                "param_rules": cls.PARAM_RULES,
                "is_check": cls.ACTIONS == ("DENY",),  # check rules must sit above the ALLOWs they protect
                "presets": cls.PRESETS,
            }
            for name, cls in RULE_TYPES.items()
        },
    }


if __name__ == "__main__":
    # Used by the Rakefile to write public/eaglegate_rules_schema.json for the tool page
    import sys

    json.dump(rules_schema(), sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
