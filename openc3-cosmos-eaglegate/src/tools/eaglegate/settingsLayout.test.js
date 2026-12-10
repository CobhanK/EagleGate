// Run with: pnpm test (node --test, no extra dependencies)
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import {
  defaultActionFor,
  isDefaultDeny,
  settingsGroups,
} from './settingsLayout.js'

// The schema the Python parser generates (public/eaglegate_rules_schema.json)
const schema = JSON.parse(
  readFileSync(
    new URL('../../../public/eaglegate_rules_schema.json', import.meta.url),
  ),
)

test('every setting the firewall has appears exactly once', () => {
  const shown = settingsGroups(schema.settings).flatMap((g) =>
    g.settings.map(([key]) => key),
  )
  assert.deepEqual([...shown].sort(), Object.keys(schema.settings).sort())
})

test('the first-packet toggle and enforcement have their own groups', () => {
  const groups = Object.fromEntries(
    settingsGroups(schema.settings).map((g) => [g.key, g]),
  )
  assert.deepEqual(
    groups.trust.settings.map(([key]) => key),
    ['untrust_on_first_packet_reject'],
  )
  assert.deepEqual(
    groups.decisions.settings.map(([key]) => key),
    ['enforcement'],
  )
  assert.equal(groups.decisions.defaultAction, true)
  assert.ok(groups.spike.settings.every(([key]) => key.startsWith('spike_')))
  assert.ok(
    groups.retention.settings.some(([key]) => key === 'audit_max_entries'),
  )
  assert.equal(groups.other, undefined)
})

test('unknown settings go to Other settings, never hidden', () => {
  const groups = settingsGroups({ future_knob: { type: 'bool' } })
  assert.deepEqual(
    groups.map((g) => g.key),
    ['decisions', 'other'],
  )
  assert.deepEqual(groups[1].settings[0][0], 'future_knob')
})

test('default deny switch maps to the file default_action', () => {
  assert.equal(isDefaultDeny({ default_action: 'DENY' }), true)
  assert.equal(isDefaultDeny({ default_action: 'ALLOW' }), false)
  assert.equal(isDefaultDeny({}), true)
  assert.equal(defaultActionFor(true), 'DENY')
  assert.equal(defaultActionFor(false), 'ALLOW')
})

test('flood protection has its own group, with the dedup switch', () => {
  const groups = Object.fromEntries(
    settingsGroups(schema.settings).map((g) => [g.key, g]),
  )
  const flood = groups.flood.settings.map(([key]) => key)
  assert.ok(flood.includes('quarantine_dedup'))
  assert.ok(flood.includes('quarantine_budget_per_window'))
  assert.ok(flood.includes('quarantine_critical_max_entries'))
  assert.equal(schema.settings.quarantine_dedup.default, false)
  assert.ok(
    !groups.retention.settings.some(([key]) => key === 'quarantine_dedup'),
  )
})
