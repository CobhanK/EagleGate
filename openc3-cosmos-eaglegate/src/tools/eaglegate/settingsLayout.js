// The Settings tab's layout: the rules file's settings (schema.settings, from
// the Python parser) grouped into cards. Only presentation: the values still
// live in the same rules file and are applied, versioned, signed and audited
// with the rules (RELOAD_RULES; the audit entry lists the changed settings).
//
// A setting the groups don't name (a newer firewall, an extension) lands in
// "Other settings", so nothing the firewall reports is ever hidden.

export const GROUPS = [
  {
    key: 'decisions',
    title: 'Decisions',
    subtitle:
      'What happens to packets no rule allows, and whether denials are enforced',
    match: (key) => key === 'enforcement',
    defaultAction: true, // the "default deny" switch (the file's default_action)
  },
  {
    key: 'trust',
    title: 'Connection trust',
    subtitle:
      'What a rejected first packet means for the rest of the connection',
    match: (key) => key.startsWith('untrust_'),
  },
  {
    key: 'spike',
    title: 'Spike warning',
    subtitle:
      'COSMOS notification (ELEVATED) or alert (SPIKE) when rejections jump',
    match: (key) => key.startsWith('spike_'),
  },
  {
    key: 'flood',
    title: 'Flood protection',
    subtitle:
      'Keeps a flood of rejected packets from burying a real attack or flooding Valkey and the log',
    match: (key) =>
      key.startsWith('quarantine_budget_') ||
      key === 'quarantine_dedup' ||
      key === 'quarantine_critical_max_entries',
  },
  {
    key: 'retention',
    title: 'Retention',
    subtitle: 'How much of the quarantine and the audit log is kept',
    match: (key) =>
      key.startsWith('quarantine_') || key === 'audit_max_entries',
  },
]

// [{ key, title, subtitle, defaultAction, settings: [[name, spec], ...] }],
// in GROUPS order, then "Other settings" if anything is left. Empty groups are
// dropped, except the one holding the default deny switch.
export function settingsGroups(settings) {
  const entries = Object.entries(settings || {})
  const used = new Set()
  const groups = GROUPS.map((group) => {
    const mine = entries.filter(([key]) => !used.has(key) && group.match(key))
    mine.forEach(([key]) => used.add(key))
    return {
      key: group.key,
      title: group.title,
      subtitle: group.subtitle,
      defaultAction: group.defaultAction === true,
      settings: mine,
    }
  }).filter((group) => group.settings.length || group.defaultAction)
  const rest = entries.filter(([key]) => !used.has(key))
  if (rest.length) {
    groups.push({
      key: 'other',
      title: 'Other settings',
      subtitle: '',
      defaultAction: false,
      settings: rest,
    })
  }
  return groups
}

// The default deny switch: on = DENY (the shipped, recommended value)
export function isDefaultDeny(doc) {
  return (doc?.default_action || 'DENY') === 'DENY'
}

export function defaultActionFor(on) {
  return on ? 'DENY' : 'ALLOW'
}
