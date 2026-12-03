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
  mode: 'manual',
  key_env: 'EAGLEGATE_RULES_KEY',
  key_configured: true,
  error: null,
  running_signed: true,
}
const byLabel = (rows) => Object.fromEntries(rows.map((r) => [r.label, r]))

test('manual signing with a key and signed rules is all ok', () => {
  const rows = byLabel(signingRows({ rules_signing: on }))
  assert.equal(rows['Rules signing'].status, 'ok')
  assert.equal(rows['Signing key'].value, 'Configured (EAGLEGATE_RULES_KEY)')
  assert.equal(rows['Running rules'].status, 'ok')
  assert.equal(securityNeedsAttention({ rules_signing: on }), false)
})

test('manual signing without a key is an error that says what to do', () => {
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

test('auto signing shows when its key was generated, never the key', () => {
  const state = {
    rules_signing: {
      enabled: true,
      mode: 'auto',
      key_source: 'valkey',
      key_configured: true,
      key_created_at: '2026-12-03T06:00:00Z',
      error: null,
      running_signed: true,
    },
  }
  const rows = byLabel(signingRows(state))
  assert.equal(rows['Rules signing'].value, 'Auto (default)')
  assert.match(rows['Rules signing'].help, /Valkey/)
  assert.equal(
    rows['Signing key'].value,
    'Generated 2026-12-03T06:00:00Z (Valkey)',
  )
  assert.equal(securityNeedsAttention(state), false)
})

test('auto signing with Valkey unavailable is an error', () => {
  const rows = byLabel(
    signingRows({
      rules_signing: {
        enabled: true,
        mode: 'auto',
        key_configured: false,
        error: 'could not get the auto signing key from Valkey',
        running_signed: false,
      },
    }),
  )
  assert.equal(rows['Signing key'].status, 'error')
  assert.match(rows['Signing key'].help, /Valkey/)
})

test('an external key service shows which key, and errors in red', () => {
  const state = {
    rules_signing: {
      enabled: true,
      mode: 'vault',
      key_source: 'vault',
      key_configured: true,
      kms_key: 'transit/eaglegate-rules at https://vault.example:8200',
      error: null,
      running_signed: true,
    },
  }
  const rows = byLabel(signingRows(state))
  assert.equal(rows['Rules signing'].value, 'Vault / OpenBao Transit')
  assert.match(rows['Rules signing'].help, /never enters COSMOS/)
  assert.equal(
    rows['Signing key'].value,
    'transit/eaglegate-rules at https://vault.example:8200',
  )
  const broken = byLabel(
    signingRows({
      rules_signing: {
        ...state.rules_signing,
        mode: 'aws-kms',
        key_configured: false,
        error:
          'aws-kms signing is misconfigured: EAGLEGATE_RULES_KMS_KEY is not set',
      },
    }),
  )
  assert.equal(broken['Rules signing'].value, 'AWS KMS')
  assert.equal(broken['Signing key'].status, 'error')
})
