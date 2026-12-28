# github-actions-security-audit-mcp

Audit your GitHub Actions workflows before someone else's rewritten tag runs code in your CI.

In March 2025 the popular `tj-actions/changed-files` action was compromised (CVE-2025-30066): every version tag was repointed, and workflows that referenced it by tag dumped their secrets into logs. Workflows pinned to a full commit SHA were not affected. This MCP server checks the patterns behind that class of incident — locally, with zero dependencies and no API key. Your workflow text never leaves your machine.

## What it checks

| Check | Why it matters |
|---|---|
| Actions pinned to tags/branches, not commit SHAs | A tag can be rewritten; a SHA cannot |
| Missing / `write-all` `permissions:` | Default `GITHUB_TOKEN` is often far broader than the job needs |
| `pull_request_target` + PR-head checkout | "Pwn request": fork code runs with secrets + write token |
| `${{ github.event.* }}` inside `run:` | Script injection via crafted PR/issue titles and branch names |
| Secrets interpolated into shell commands | Process lists and transformed output defeat log masking |
| `curl … \| bash`, TLS verification off | Remote code that can change under you |
| `persist-credentials` left on | Token sits in `.git/config` for later steps to read |
| Self-hosted runners on PR triggers | Fork code on your infrastructure |
| Unpinned container images, hardcoded tokens | Floating `latest`, credentials in git history (values never echoed back) |

Every audit returns a 0–100 score, a per-action pinning table, and issues with concrete fixes.

## Tools

- `audit_workflow` — audit one workflow YAML
- `audit_workflows` — audit several files, worst/average score
- `harden_workflow` — auto-patch: least-privilege `permissions:`, injection → quoted env vars, `persist-credentials: false`; SHA pinning stays a listed manual TODO (a SHA must be resolved, never invented)
- `pinning_plan` — exact `gh api` command to resolve each tag to a SHA + Dependabot config to keep pins fresh
- `compare_workflows` — score delta and fixed/introduced findings between two versions
- `hardening_checklist` — profiles: `ci`, `release` (OIDC), `pr-automation`, `scheduled`

## Install

```bash
npx -y github-actions-security-audit-mcp        # MCP server (stdio)
```

Claude Code plugin: add this repo as a marketplace, then install `github-actions-security-audit`.

CLI / CI gate:

```bash
npx -y github-actions-security-audit-mcp . --fail-on=serious   # scans .github/workflows/
npx -y github-actions-security-audit-mcp .github/workflows/ci.yml --harden
npx -y github-actions-security-audit-mcp .github/workflows/ci.yml --pinning-plan
```

## Honest limits

Static, line-based analysis — not a full YAML parser and not a runtime monitor. It will not catch every expression trick, and a clean score is not a guarantee. Pair it with Dependabot (github-actions ecosystem) and, for high-value pipelines, runtime egress monitoring.

## Sibling tools

plugin-preflight-mcp · groundtruth-mcp · ai-visibility-audit-mcp · a11y-audit-mcp · email-auth-audit-mcp · privacy-cookie-audit-mcp · social-post-preflight-mcp · deploy-env-preflight-mcp

MIT
