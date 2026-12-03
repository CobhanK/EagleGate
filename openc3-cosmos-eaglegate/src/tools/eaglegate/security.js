// The "Security settings" card on the Settings tab (decisions C16, C18): what protects
// the firewall itself, read-only. Rules signing is a deployment setting (the
// plugin variable rules_signing), so nothing here changes it: the page only
// reports what the firewall says in interface_details()["firewall"].
//
// Each row: { label, value, status: 'ok' | 'warn' | 'error', help }.

export const SIGNING_VARIABLE = 'rules_signing'

export function signingRows(state) {
  const signing = state?.rules_signing
  if (!signing) {
    return [
      {
        label: 'Rules signing',
        value: 'unknown',
        status: 'warn',
        help: 'The firewall did not report its signing state (an older plugin version?).',
      },
    ]
  }
  const rows = []
  if (signing.mode === 'off') {
    rows.push({
      label: 'Rules signing',
      value: 'Off',
      status: 'warn',
      help:
        'Off (the default for the plugin variable rules_signing). Anyone with direct access to the COSMOS bucket ' +
        '(its credentials, or root on the host) can change the active rules without EagleGate noticing.',
    })
    return rows
  }
  rows.push({
    label: 'Rules signing',
    value: signing.mode === 'on' ? 'On' : 'Invalid setting',
    status: signing.mode === 'on' ? 'ok' : 'error',
    help: 'The firewall signs every rule set it activates and loads only a correctly signed one.',
  })
  rows.push({
    label: 'Signing key',
    value: signing.key_configured
      ? signing.error
        ? 'Unusable'
        : `Configured (${signing.key_env})`
      : 'Missing',
    status: signing.key_configured && !signing.error ? 'ok' : 'error',
    help: signing.error || 'The key is a COSMOS secret and is never shown.',
  })
  rows.push({
    label: 'Running rules',
    value: signing.running_signed ? 'Signed' : 'Not signed',
    status: signing.running_signed ? 'ok' : 'error',
    help: signing.running_signed
      ? 'Verified at load, or signed when applied.'
      : 'Apply the rules from this page once to create the first signed file.',
  })
  return rows
}

const ENFORCEMENT_HELP = {
  enforce: 'Denied packets are withheld.',
  monitor:
    'Nothing is withheld: packets the rules would deny are delivered and only recorded.',
}

export function securityRows(state) {
  const settings = state?.settings || {}
  const rows = signingRows(state)
  const enforcement = settings.enforcement || 'enforce'
  rows.push({
    label: 'Enforcement',
    value: enforcement === 'monitor' ? 'Monitor' : 'Enforce',
    status: enforcement === 'monitor' ? 'warn' : 'ok',
    help: ENFORCEMENT_HELP[enforcement] || '',
  })
  rows.push({
    label: 'Untrusted connections',
    value:
      settings.untrust_on_first_packet_reject === false
        ? 'First rejection ignored'
        : 'Untrusted after a rejected first packet',
    status: 'ok',
    help: 'A rules setting; see Restore trust.',
  })
  rows.push({
    label: 'Spike warning',
    value: settings.spike_detection === false ? 'Off' : 'On',
    status: settings.spike_detection === false ? 'warn' : 'ok',
    help: 'Raises a COSMOS notification or alert when rejections jump above normal.',
  })
  if (settings.quarantine_max_entries !== undefined) {
    const days = settings.quarantine_max_age_days
    rows.push({
      label: 'Quarantine kept',
      value:
        `${settings.quarantine_max_entries} entries` +
        (days ? `, ${days} days` : ''),
      status: 'ok',
      help: `Audit log keeps ${settings.audit_max_entries} entries.`,
    })
  }
  return rows
}

// True when something needs an admin's attention
export function securityNeedsAttention(state) {
  return securityRows(state).some((row) => row.status === 'error')
}
