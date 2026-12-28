'use strict';
const { test } = require('node:test');
const assert = require('node:assert');
const { auditWorkflow, auditWorkflows, hardenWorkflow, pinningPlan, compareWorkflows, hardeningChecklist } = require('../src/lib');

const BAD = `name: CI
on:
  pull_request_target:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - uses: tj-actions/changed-files@v45
      - run: echo "\${{ github.event.issue.title }}"
      - run: curl -fsSL https://example.com/install.sh | bash
`;
const GOOD = `name: CI
permissions:
  contents: read
on:
  push:
concurrency:
  group: ci-\${{ github.ref }}
  cancel-in-progress: true
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false
      - run: npm test
        env:
          TITLE: \${{ github.event.issue.title }}
`;

test('pwn request + injection are critical', () => {
  const r = auditWorkflow({ content: BAD });
  assert.ok(r.issues.some(i => i.rule === 'pwn-request' && i.severity === 'critical'));
  assert.ok(r.issues.some(i => i.rule === 'script-injection'));
  assert.ok(r.score < 50);
});
test('third-party tag ref is serious, official tag moderate', () => {
  const r = auditWorkflow({ content: BAD });
  assert.ok(r.issues.some(i => i.rule === 'tag-ref-third-party'));
  assert.ok(r.issues.some(i => i.rule === 'tag-ref'));
});
test('hardened workflow scores high', () => {
  const r = auditWorkflow({ content: GOOD });
  assert.ok(r.score >= 90, JSON.stringify(r.issues));
  assert.strictEqual(r.actions[0].pinned_to_sha, true);
});
test('missing permissions + write-all', () => {
  assert.ok(auditWorkflow({ content: BAD }).issues.some(i => i.rule === 'missing-permissions'));
  const w = auditWorkflow({ content: 'name: x\npermissions: write-all\non: push\njobs: {}\n' });
  assert.ok(w.issues.some(i => i.rule === 'write-all' && i.severity === 'critical'));
});
test('secret in run and curl pipe shell flagged; env secret ok', () => {
  const r = auditWorkflow({ content: 'name: x\npermissions: {contents: read}\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n      - run: deploy --key ${{ secrets.API_KEY }}\n' });
  assert.ok(r.issues.some(i => i.rule === 'secret-in-run'));
  assert.ok(auditWorkflow({ content: BAD }).issues.some(i => i.rule === 'curl-pipe-shell'));
});
test('hardcoded token flagged without echoing value', () => {
  const tok = 'ghp_' + 'A'.repeat(36);
  const r = auditWorkflow({ content: `name: x\non: push\nenv:\n  T: ${tok}\njobs: {}\n` });
  assert.ok(r.issues.some(i => i.rule === 'hardcoded-secret'));
  assert.ok(!JSON.stringify(r).includes(tok));
});
test('branch ref and self-hosted PR runner', () => {
  const r = auditWorkflow({ content: 'name: x\npermissions: {contents: read}\non:\n  pull_request:\njobs:\n  a:\n    runs-on: [self-hosted, linux]\n    timeout-minutes: 5\n    steps:\n      - uses: some/action@main\n' });
  assert.ok(r.issues.some(i => i.rule === 'branch-ref'));
  assert.ok(r.issues.some(i => i.rule === 'self-hosted-pr'));
});
test('harden adds permissions, fixes injection, lists pin todos', () => {
  const h = hardenWorkflow({ content: BAD });
  assert.match(h.hardened_yaml, /permissions:\n  contents: read/);
  assert.ok(!/run: echo "\$\{\{/.test(h.hardened_yaml));
  assert.ok(h.manual_todos.some(t => t.includes('Pin tj-actions/changed-files')));
  assert.ok(h.score_after > h.score_before);
});
test('pinning plan gives gh api command + dependabot', () => {
  const p = pinningPlan({ content: BAD });
  const tj = p.actions.find(a => a.uses.startsWith('tj-actions'));
  assert.match(tj.resolve_command, /gh api repos\/tj-actions\/changed-files\/git\/ref\/tags\/v45/);
  assert.match(p.dependabot_config, /github-actions/);
});
test('compare + multi + checklist', () => {
  const c = compareWorkflows({ before: BAD, after: GOOD });
  assert.ok(c.delta > 0 && c.fixed.length > 0);
  const m = auditWorkflows({ files: [{ path: 'a.yml', content: BAD }, { path: 'b.yml', content: GOOD }] });
  assert.strictEqual(m.workflows, 2);
  assert.ok(hardeningChecklist({ profile: 'release' }).checklist.some(i => /OIDC/.test(i.item)));
  assert.throws(() => hardeningChecklist({ profile: 'nope' }));
});
