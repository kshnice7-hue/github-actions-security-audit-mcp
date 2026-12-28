#!/usr/bin/env node
'use strict';
const fs = require('fs');
const { auditWorkflow, auditWorkflows, hardenWorkflow, pinningPlan, compareWorkflows, hardeningChecklist, scanDirectory } = require('../src/lib');

const TOOLS = [
  { name: 'audit_workflow', description: 'Audit one GitHub Actions workflow YAML for supply-chain and injection risks: actions pinned to mutable tags/branches instead of commit SHAs (tj-actions-style tag rewrites), missing/write-all GITHUB_TOKEN permissions, pull_request_target + PR-head checkout (pwn request), ${{ github.event.* }} script injection in run steps, secrets interpolated into shell, curl|bash, TLS-off downloads, persisted checkout credentials, self-hosted runners on PRs, unpinned container images, hardcoded tokens (values never echoed). Returns 0-100 score, grade, per-action pinning table, issues with fixes.',
    inputSchema: { type: 'object', properties: { content: { type: 'string', description: 'Workflow YAML text' }, name: { type: 'string' } }, required: ['content'] } },
  { name: 'audit_workflows', description: 'Audit several workflow files at once ([{path, content}]); returns worst/average score plus per-workflow results.',
    inputSchema: { type: 'object', properties: { files: { type: 'array', items: { type: 'object', properties: { path: { type: 'string' }, content: { type: 'string' } }, required: ['content'] } } }, required: ['files'] } },
  { name: 'harden_workflow', description: 'Auto-harden a workflow YAML: add/replace top-level permissions with contents: read, rewrite ${{ }} script-injection interpolations in run steps to quoted env-var references, add persist-credentials: false to checkout. Returns hardened YAML, score before/after, and manual TODOs (SHA pinning and pwn-request removal cannot be invented safely).',
    inputSchema: { type: 'object', properties: { content: { type: 'string' } }, required: ['content'] } },
  { name: 'pinning_plan', description: 'For every action in a workflow: whether it is SHA-pinned, the exact `gh api` command to resolve its tag to a commit SHA, the replacement line, and a Dependabot config that keeps pins fresh.',
    inputSchema: { type: 'object', properties: { content: { type: 'string' } }, required: ['content'] } },
  { name: 'compare_workflows', description: 'Diff two workflow versions by security findings: score delta, fixed issues, newly introduced issues, remaining issues.',
    inputSchema: { type: 'object', properties: { before: { type: 'string' }, after: { type: 'string' } }, required: ['before', 'after'] } },
  { name: 'hardening_checklist', description: 'Profile checklist for hardening GitHub Actions: ci, release (OIDC publishing), pr-automation (pull_request_target bots), or scheduled jobs.',
    inputSchema: { type: 'object', properties: { profile: { type: 'string', enum: ['ci', 'release', 'pr-automation', 'scheduled'] } } } },
];

async function callTool(name, args = {}) {
  switch (name) {
    case 'audit_workflow': return auditWorkflow(args);
    case 'audit_workflows': return auditWorkflows(args);
    case 'harden_workflow': return hardenWorkflow(args);
    case 'pinning_plan': return pinningPlan(args);
    case 'compare_workflows': return compareWorkflows(args);
    case 'hardening_checklist': return hardeningChecklist(args);
    default: throw new Error(`Unknown tool: ${name}`);
  }
}

function runCli(argv) {
  const target = argv.find(a => !a.startsWith('--')) || '.';
  const failOn = (argv.find(a => a.startsWith('--fail-on=')) || '').split('=')[1];
  if (!fs.existsSync(target)) { console.error('Usage: github-actions-security-audit <repo-dir|workflow.yml> [--fail-on=serious] [--harden] [--pinning-plan]'); process.exit(2); }
  const isFile = fs.statSync(target).isFile();
  const files = isFile ? [{ path: target, content: fs.readFileSync(target, 'utf8') }] : scanDirectory(target);
  if (argv.includes('--harden')) { console.log(hardenWorkflow({ content: files[0].content }).hardened_yaml); return; }
  if (argv.includes('--pinning-plan')) { console.log(JSON.stringify(pinningPlan({ content: files[0].content }), null, 2)); return; }
  const result = files.length === 1 ? auditWorkflow({ name: files[0].path, content: files[0].content }) : auditWorkflows({ files });
  console.log(JSON.stringify(result, null, 2));
  if (failOn) {
    const order = ['minor', 'moderate', 'serious', 'critical'];
    const all = result.issues || result.results.flatMap(r => r.issues);
    if (all.some(i => order.indexOf(i.severity) >= order.indexOf(failOn))) process.exit(1);
  }
}

function runMcp() {
  process.stdout.on('error', () => process.exit(0));
  let buf = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', async chunk => {
    buf += chunk; let idx;
    while ((idx = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, idx).trim(); buf = buf.slice(idx + 1);
      if (!line) continue;
      let msg; try { msg = JSON.parse(line); } catch { continue; }
      const reply = obj => process.stdout.write(JSON.stringify(obj) + '\n');
      if (msg.method === 'initialize') reply({ jsonrpc: '2.0', id: msg.id, result: { protocolVersion: msg.params?.protocolVersion || '2024-11-05', capabilities: { tools: {} }, serverInfo: { name: 'github-actions-security-audit-mcp', version: '0.1.0' } } });
      else if (msg.method === 'tools/list') reply({ jsonrpc: '2.0', id: msg.id, result: { tools: TOOLS } });
      else if (msg.method === 'tools/call') {
        try { const out = await callTool(msg.params.name, msg.params.arguments || {});
          reply({ jsonrpc: '2.0', id: msg.id, result: { content: [{ type: 'text', text: JSON.stringify(out, null, 2) }] } });
        } catch (e) { reply({ jsonrpc: '2.0', id: msg.id, result: { isError: true, content: [{ type: 'text', text: `Error: ${e.message}` }] } }); }
      }
      else if (msg.method === 'ping') reply({ jsonrpc: '2.0', id: msg.id, result: {} });
      else if (msg.id !== undefined && !String(msg.method || '').startsWith('notifications/'))
        reply({ jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: `Method not found: ${msg.method}` } });
    }
  });
}

if (process.argv.length > 2) { try { runCli(process.argv.slice(2)); } catch (e) { console.error(e.message); process.exit(2); } }
else runMcp();
