// Run with: pnpm test (node --test, no extra dependencies)
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  securityNeedsAttention,
  securityRows,
  signingRows,
} from './security.js'

const on = {
  enabled: true,
  mode: 'on',
  key_env: 'EAGLEGATE_RULES_KEY',
  key_configured: true,
  error: null,
  running_signed: true,
}
const byLabel = (rows) => Object.fromEntries(rows.map((r) => [r.label, r]))

test('signing on with a key and signed rules is all ok', () => {
  const rows = byLabel(signingRows({ rules_signing: on }))
  assert.equal(rows['Rules signing'].status, 'ok')
  assert.equal(rows['Signing key'].value, 'Configured (EAGLEGATE_RULES_KEY)')
  assert.equal(rows['Running rules'].status, 'ok')
  assert.equal(securityNeedsAttention({ rules_signing: on }), false)
})

test('signing on without a key is an error that says what to do', () => {
  const state = {
    rules_signing: {
      ...on,
      key_configured: false,
      running_signed: false,
      error: 'signing is on but no key is configured',
    },
  }
  const rows = byLabel(signingRows(state))
  assert.equal(rows['Signing key'].value, 'Missing')
  assert.equal(rows['Signing key'].status, 'error')
  assert.match(rows['Signing key'].help, /no key is configured/)
  assert.equal(rows['Running rules'].status, 'error')
  assert.equal(securityNeedsAttention(state), true)
})

test('signing off is a warning and shows no key rows', () => {
  const rows = signingRows({
    rules_signing: {
      ...on,
      enabled: false,
      mode: 'off',
      key_configured: false,
    },
  })
  assert.deepEqual(
    rows.map((r) => [r.label, r.value, r.status]),
    [['Rules signing', 'Off', 'warn']],
  )
})

test('an invalid mode is an error', () => {
  const rows = signingRows({ rules_signing: { ...on, mode: 'invalid' } })
  assert.equal(rows[0].status, 'error')
})

test('a firewall that reports nothing is a warning, not a crash', () => {
  assert.equal(signingRows(null)[0].status, 'warn')
  assert.ok(securityRows(undefined).length > 1)
})

test('rules settings are reported but never as errors', () => {
  const rows = byLabel(
    securityRows({
      rules_signing: on,
      settings: {
        enforcement: 'monitor',
        spike_detection: false,
        quarantine_max_entries: 500,
        quarantine_max_age_days: 7,
        audit_max_entries: 900,
      },
    }),
  )
  assert.equal(rows.Enforcement.status, 'warn')
  assert.equal(rows['Spike warning'].value, 'Off')
  assert.equal(rows['Quarantine kept'].value, '500 entries, 7 days')
  assert.match(rows['Quarantine kept'].help, /900/)
})
