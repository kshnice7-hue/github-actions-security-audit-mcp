'use strict';
const fs = require('fs');
const path = require('path');

const SEV_POINTS = { critical: 25, serious: 12, moderate: 6, minor: 2 };
const INJECTION_CTX = /\$\{\{\s*(github\.event\.[\w.[\]'"]+|github\.head_ref|inputs\.[\w-]+|github\.event\.inputs\.[\w-]+)[^}]*\}\}/g;
const SECRET_PATTERNS = [
  [/\bghp_[A-Za-z0-9]{20,}\b/, 'GitHub personal access token'],
  [/\bgithub_pat_[A-Za-z0-9_]{20,}\b/, 'GitHub fine-grained token'],
  [/\bAKIA[0-9A-Z]{16}\b/, 'AWS access key id'],
  [/\bsk-[A-Za-z0-9]{20,}\b/, 'API secret key'],
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----/, 'private key'],
];

function grade(score) { return score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 65 ? 'C' : score >= 50 ? 'D' : 'F'; }

function parseUses(text) {
  const out = [];
  text.split('\n').forEach((line, i) => {
    const m = line.match(/^\s*-?\s*uses:\s*['"]?([^\s'"#]+)['"]?\s*(?:#\s*(.*))?$/);
    if (m) out.push({ ref: m[1], comment: (m[2] || '').trim(), line: i + 1 });
  });
  return out;
}

function classifyUse(u) {
  const ref = u.ref;
  if (ref.startsWith('./') || ref.startsWith('../')) return { kind: 'local', pinned: true };
  if (ref.startsWith('docker://')) {
    return { kind: 'docker', pinned: /@sha256:[a-f0-9]{64}/.test(ref), name: ref.slice(9) };
  }
  const at = ref.lastIndexOf('@');
  if (at < 0) return { kind: 'action', pinned: false, name: ref, version: null };
  const name = ref.slice(0, at), version = ref.slice(at + 1);
  return { kind: 'action', name, version, pinned: /^[a-f0-9]{40}$/.test(version),
    official: /^(actions|github)\//.test(name),
    branchLike: !/^v?\d/.test(version) && !/^[a-f0-9]{40}$/.test(version) };
}

function runLines(text) {
  // Returns [{line, text}] for lines that execute in a shell: `run: cmd` and block scalars under run:
  const lines = text.split('\n'), out = [];
  let blockIndent = -1;
  lines.forEach((raw, i) => {
    const indent = raw.match(/^\s*/)[0].length;
    if (blockIndent >= 0) {
      if (raw.trim() && indent <= blockIndent) blockIndent = -1;
      else { out.push({ line: i + 1, text: raw }); return; }
    }
    const m = raw.match(/^(\s*)-?\s*run:\s*(.*)$/);
    if (m) {
      if (/^[|>][+-]?\s*$/.test(m[2])) blockIndent = indent;
      else if (m[2]) out.push({ line: i + 1, text: m[2] });
    }
  });
  return out;
}

function auditWorkflow({ name = 'workflow.yml', content } = {}) {
  if (!content || typeof content !== 'string') throw new Error('content (workflow YAML text) is required');
  const issues = [];
  const add = (severity, rule, detail, fix, line) => issues.push({ severity, rule, detail, fix, ...(line ? { line } : {}) });
  const text = content;

  // Hardcoded secrets (values never echoed)
  for (const [re, label] of SECRET_PATTERNS)
    if (re.test(text)) add('critical', 'hardcoded-secret', `A ${label} appears literally in the workflow.`, 'Move it to GitHub Secrets / OIDC, rotate the exposed value, and purge it from git history.');

  // Triggers
  const prTarget = /^\s*pull_request_target\s*:/m.test(text) || /^\s*on:\s*\[.*pull_request_target/m.test(text);
  const workflowRun = /^\s*workflow_run\s*:/m.test(text);
  const pullRequest = /^\s*pull_request\s*:/m.test(text);
  const checkoutHead = /ref:\s*['"]?\$\{\{\s*github\.event\.pull_request\.head\.(sha|ref)/.test(text) ||
    /ref:\s*['"]?\$\{\{\s*github\.head_ref/.test(text);
  if (prTarget && checkoutHead)
    add('critical', 'pwn-request', 'pull_request_target checks out the PR head ref: untrusted fork code runs with a write token and secrets.', 'Never check out PR head code under pull_request_target. Use pull_request for untrusted code, or split into a privileged workflow_run that only consumes artifacts.');
  else if (prTarget)
    add('serious', 'dangerous-trigger', 'pull_request_target runs in the base-repo context with secrets and a write token.', 'Keep it minimal: no checkout of PR code, no running PR-controlled scripts, least-privilege permissions.');
  if (workflowRun)
    add('moderate', 'dangerous-trigger', 'workflow_run runs privileged after another workflow; artifacts/inputs from the triggering run are untrusted.', 'Validate artifact contents before use; do not execute code downloaded from the triggering run.');

  // Permissions
  const hasTopPerms = /^permissions\s*:/m.test(text);
  if (/permissions:\s*write-all/.test(text))
    add('critical', 'write-all', 'permissions: write-all grants the GITHUB_TOKEN write access to everything.', 'Replace with contents: read at top level and add narrow per-job writes only where needed.');
  else if (!hasTopPerms)
    add('serious', 'missing-permissions', 'No top-level permissions block: the GITHUB_TOKEN falls back to the repository default, which is often permissive.', 'Add `permissions: { contents: read }` at top level; grant writes per job.');
  const writeScopes = [...text.matchAll(/^\s{2,}([\w-]+):\s*write\s*$/gm)].map(m => m[1]);
  for (const scope of [...new Set(writeScopes)]) {
    if (scope === 'id-token')
      add('moderate', 'oidc-write', 'id-token: write enables OIDC federation; correct for cloud deploys, dangerous if the trust policy is broad.', 'Scope the cloud trust policy to this repo + branch/environment, and keep id-token: write only on the deploy job.');
    else
      add('moderate', 'write-scope', `Token scope '${scope}: write' is granted.`, `Confirm the job truly needs ${scope} write; prefer read and scope writes to the single job that needs them.`);
  }

  // Action pinning
  const uses = parseUses(text).map(u => ({ ...u, ...classifyUse(u) }));
  for (const u of uses) {
    if (u.kind === 'local' || u.pinned) continue;
    if (u.kind === 'docker')
      add('moderate', 'unpinned-docker', `Docker action ${u.name} is not pinned by digest.`, 'Pin docker:// images by @sha256:<digest>.', u.line);
    else if (!u.version)
      add('serious', 'unpinned-action', `${u.name} has no ref at all.`, 'Pin to a full 40-character commit SHA with a version comment.', u.line);
    else if (u.branchLike)
      add('serious', 'branch-ref', `${u.name}@${u.version} tracks a mutable branch; whoever pushes to it runs code in your CI.`, 'Pin to a full commit SHA; let Dependabot propose updates.', u.line);
    else if (u.official)
      add('moderate', 'tag-ref', `${u.name}@${u.version} is a mutable tag, not a commit SHA.`, 'Pin to a full commit SHA with a `# ${u.version}` comment.', u.line);
    else
      add('serious', 'tag-ref-third-party', `Third-party ${u.name}@${u.version} is a mutable tag. Tag rewrites of popular actions (e.g. tj-actions/changed-files, CVE-2025-30066) have dumped CI secrets.`, 'Pin to a full commit SHA; enable Dependabot for github-actions to keep pins fresh.', u.line);
  }

  // Script injection + secret handling in run steps
  for (const { line, text: cmd } of runLines(text)) {
    const inj = cmd.match(INJECTION_CTX);
    if (inj)
      add('critical', 'script-injection', `Untrusted context ${inj[0]} is interpolated directly into a shell command; a crafted title/branch/input can break out and run arbitrary code.`, 'Pass it through an env: variable and reference "$VAR" quoted in the script.', line);
    if (/\$\{\{\s*secrets\./.test(cmd))
      add('serious', 'secret-in-run', 'A secret is interpolated directly into a run command (visible in process lists / transformed output defeats masking).', 'Pass secrets via env: and reference "$VAR"; never echo or transform them.', line);
    if (/\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba)?sh\b/.test(cmd))
      add('serious', 'curl-pipe-shell', 'Downloads and executes a remote script in one step; the URL content can change under you.', 'Pin a versioned artifact, verify its checksum/signature, then execute.', line);
    if (/\bcurl\b[^|]*\s-k\b|--insecure\b|--no-check-certificate\b/.test(cmd))
      add('moderate', 'tls-verification-off', 'TLS certificate verification is disabled for a download.', 'Remove -k/--insecure; fix the CA chain instead.', line);
    if (/\becho\b.*\$\{\{\s*github\.token/.test(cmd) || /ghp_|github_pat_/.test(cmd) && /\becho\b/.test(cmd))
      add('serious', 'token-echo', 'A token appears in an echo command.', 'Never print tokens; masking is not a guarantee.', line);
  }

  // Checkout credential persistence
  const hasCheckout = uses.some(u => /^actions\/checkout/.test(u.name || ''));
  if (hasCheckout && !/persist-credentials:\s*false/.test(text) && (prTarget || writeScopes.length))
    add('moderate', 'persist-credentials', 'actions/checkout persists the token in .git/config by default; later steps (or PR code) can read it.', 'Set persist-credentials: false unless a later step pushes with that token.');

  // Self-hosted runners on untrusted triggers
  if (/runs-on:\s*\[?.*self-hosted/.test(text) && (pullRequest || prTarget))
    add('serious', 'self-hosted-pr', 'Self-hosted runner executes pull-request workflows; fork PR code would run on your infrastructure.', 'Use GitHub-hosted runners for PRs, or require approval + ephemeral isolated runners.');

  // Container images unpinned
  for (const m of text.matchAll(/^\s*(?:image|container):\s*['"]?([^\s'"]+)['"]?\s*$/gm)) {
    if (!/@sha256:/.test(m[1]) && (/ :latest$/.test(' ' + m[1]) || !m[1].includes(':')))
      add('moderate', 'unpinned-image', `Container image ${m[1]} floats on latest/no tag.`, 'Pin image by digest (@sha256:...) or at least an exact version tag.');
  }

  // Hygiene
  if (/^\s*jobs\s*:/m.test(text) && !/timeout-minutes\s*:/.test(text))
    add('minor', 'no-timeout', 'No timeout-minutes: a hung job burns runner minutes up to the 6-hour default.', 'Set timeout-minutes per job (e.g. 15-30).');
  if (/continue-on-error:\s*true/.test(text))
    add('minor', 'continue-on-error', 'continue-on-error: true can silently mask a failing security/test step.', 'Keep it only where failure is genuinely optional, and surface the outcome.');
  if (!/^\s*concurrency\s*:/m.test(text) && /^\s*push\s*:/m.test(text))
    add('minor', 'no-concurrency', 'No concurrency group on a push workflow; superseded runs keep burning minutes and can race deploys.', 'Add concurrency with cancel-in-progress for CI (not for releases).');

  const byRule = {};
  let score = 100;
  for (const i of issues) {
    byRule[i.rule] = (byRule[i.rule] || 0) + 1;
    if (byRule[i.rule] <= 3) score -= SEV_POINTS[i.severity]; // cap repeat deductions per rule
  }
  score = Math.max(0, score);
  const counts = {};
  for (const i of issues) counts[i.severity] = (counts[i.severity] || 0) + 1;
  return {
    workflow: name, score, grade: grade(score),
    triggers: { pull_request_target: prTarget, pull_request: pullRequest, workflow_run: workflowRun },
    actions: uses.map(u => ({ uses: u.ref, kind: u.kind, pinned_to_sha: !!u.pinned, line: u.line })),
    issue_counts: counts, issues,
    verdict: counts.critical ? 'Do not merge as-is: critical findings present.'
      : counts.serious ? 'Fix serious findings before relying on this workflow.'
      : issues.length ? 'Usable; address the remaining findings.' : 'No findings from these checks. This is a static pass, not a guarantee.',
  };
}

function auditWorkflows({ files } = {}) {
  if (!Array.isArray(files) || !files.length) throw new Error('files: [{path, content}] is required');
  const results = files.map(f => auditWorkflow({ name: f.path || 'workflow.yml', content: f.content }));
  const worst = Math.min(...results.map(r => r.score));
  return { workflows: results.length, worst_score: worst, worst_grade: grade(worst),
    average_score: Math.round(results.reduce((a, r) => a + r.score, 0) / results.length), results };
}

function hardenWorkflow({ content } = {}) {
  if (!content) throw new Error('content is required');
  const before = auditWorkflow({ content });
  let yaml = content;
  const changes = [], todos = [];

  if (/permissions:\s*write-all/.test(yaml)) {
    yaml = yaml.replace(/permissions:\s*write-all/, 'permissions:\n  contents: read');
    changes.push('Replaced permissions: write-all with contents: read (re-add narrow per-job writes where a job truly needs them).');
  } else if (!/^permissions\s*:/m.test(yaml)) {
    yaml = yaml.replace(/^(name:.*\n)/m, '$1permissions:\n  contents: read\n');
    if (!/^permissions\s*:/m.test(yaml)) yaml = 'permissions:\n  contents: read\n' + yaml;
    changes.push('Added top-level permissions: contents: read.');
  }

  // Script injection -> env var references (env block itself is a manual TODO, names are deterministic)
  const envVars = new Set();
  yaml = yaml.split('\n').map(line => {
    if (!/run:/.test(line) && !/^\s{6,}\S/.test(line)) return line;
    return line.replace(INJECTION_CTX, (m, ctx) => {
      const varName = ctx.replace(/^github\.event\./, 'EVENT_').replace(/^github\./, '').replace(/^inputs\./, 'INPUT_')
        .replace(/[^A-Za-z0-9]+/g, '_').toUpperCase();
      envVars.add(`${varName}: \${{ ${ctx} }}`);
      return `"$${varName}"`;
    });
  }).join('\n');
  if (envVars.size) {
    changes.push('Replaced direct ${{ }} interpolation in run commands with quoted env-var references.');
    todos.push('Add these to the step env: block(s):\n' + [...envVars].map(v => '  ' + v).join('\n'));
  }

  // persist-credentials on checkout steps without a with: block
  const lines = yaml.split('\n'), out = [];
  for (let i = 0; i < lines.length; i++) {
    out.push(lines[i]);
    const m = lines[i].match(/^(\s*)-?\s*uses:\s*['"]?actions\/checkout@/);
    if (m && !/persist-credentials/.test(yaml)) {
      const next = lines.slice(i + 1).find(l => l.trim());
      if (!next || !/^\s*with\s*:/.test(next)) {
        const indent = m[1] + '  ';
        out.push(`${indent}with:`, `${indent}  persist-credentials: false`);
        changes.push('Added persist-credentials: false to actions/checkout.');
      } else todos.push('Add persist-credentials: false under the existing actions/checkout with: block.');
    }
  }
  yaml = out.join('\n');

  for (const u of parseUses(content).map(u => ({ ...u, ...classifyUse(u) })))
    if (u.kind === 'action' && !u.pinned)
      todos.push(`Pin ${u.ref} to a full commit SHA (see pinning_plan tool for the resolve command); a SHA cannot be invented safely here.`);
  if (/pull_request_target/.test(content) && /pull_request\.head/.test(content))
    todos.push('CRITICAL manual fix: remove the PR-head checkout under pull_request_target; this cannot be auto-patched safely.');

  const after = auditWorkflow({ content: yaml });
  return { score_before: before.score, score_after: after.score, changes, manual_todos: todos,
    remaining_issues: after.issues, hardened_yaml: yaml };
}

function pinningPlan({ content } = {}) {
  if (!content) throw new Error('content is required');
  const uses = parseUses(content).map(u => ({ ...u, ...classifyUse(u) }));
  const plan = uses.filter(u => u.kind === 'action').map(u => ({
    uses: u.ref, pinned: !!u.pinned,
    ...(u.pinned ? {} : {
      resolve_command: `gh api repos/${u.name.split('/').slice(0, 2).join('/')}/git/ref/tags/${u.version || '<tag>'} --jq .object.sha`,
      replacement: `${u.name}@<40-char-sha> # ${u.version || ''}`.trim(),
      note: 'If the tag is annotated, dereference: gh api repos/<owner>/<repo>/git/tags/<sha> --jq .object.sha',
    }),
  }));
  return {
    actions: plan,
    dependabot_config: ['# .github/dependabot.yml — keeps SHA pins fresh via reviewed PRs',
      'version: 2', 'updates:', '  - package-ecosystem: "github-actions"',
      '    directory: "/"', '    schedule:', '      interval: "weekly"'].join('\n'),
    note: 'Pinning without Dependabot rots; pinning with it gives reviewed, diffable updates.',
  };
}

function compareWorkflows({ before, after } = {}) {
  if (!before || !after) throw new Error('before and after workflow YAML are required');
  const a = auditWorkflow({ name: 'before', content: before });
  const b = auditWorkflow({ name: 'after', content: after });
  const key = i => `${i.rule}|${i.detail}`;
  const aKeys = new Set(a.issues.map(key)), bKeys = new Set(b.issues.map(key));
  return { score_before: a.score, score_after: b.score, delta: b.score - a.score,
    fixed: a.issues.filter(i => !bKeys.has(key(i))),
    introduced: b.issues.filter(i => !aKeys.has(key(i))),
    remaining: b.issues };
}

const CHECKLISTS = {
  ci: ['permissions: contents: read at top level', 'Pin every action to a full SHA + Dependabot github-actions updates',
    'No ${{ github.event.* }} inside run: — pass via env:', 'persist-credentials: false on checkout',
    'timeout-minutes + concurrency cancel-in-progress', 'GitHub-hosted runners for fork PRs'],
  release: ['id-token: write only on the publish job; cloud trust policy scoped to repo+environment',
    'Prefer OIDC over long-lived cloud keys / npm tokens; if a token is unavoidable, scope + expiry',
    'environment: with required reviewers for production', 'Pin actions to SHAs; generate provenance/attestation where supported',
    'No continue-on-error on publish/sign steps'],
  'pr-automation': ['Never check out PR head under pull_request_target', 'Treat PR title/body/branch as attacker input (env vars, never run interpolation)',
    'contents: read + only the write scope the bot needs (e.g. pull-requests: write)', 'Do not run PR-controlled scripts with secrets present'],
  scheduled: ['Least-privilege permissions; scheduled jobs are a quiet persistence target', 'Pin actions to SHAs (a tag rewrite hits you with nobody watching)',
    'timeout-minutes set; alert on failure instead of continue-on-error'],
};
function hardeningChecklist({ profile = 'ci' } = {}) {
  const items = CHECKLISTS[profile];
  if (!items) throw new Error(`profile must be one of: ${Object.keys(CHECKLISTS).join(', ')}`);
  return { profile, checklist: items.map((item, i) => ({ n: i + 1, item })) };
}

function scanDirectory(dir) {
  const wfDir = path.join(dir, '.github', 'workflows');
  const base = fs.existsSync(wfDir) ? wfDir : dir;
  const files = [];
  for (const entry of fs.readdirSync(base)) {
    if (/\.ya?ml$/.test(entry)) {
      const p = path.join(base, entry);
      if (fs.statSync(p).isFile()) files.push({ path: entry, content: fs.readFileSync(p, 'utf8') });
    }
  }
  if (!files.length) throw new Error(`No workflow YAML found in ${base}`);
  return files;
}

module.exports = { auditWorkflow, auditWorkflows, hardenWorkflow, pinningPlan, compareWorkflows, hardeningChecklist, scanDirectory };
