---
name: github-actions-security-audit
description: Audit GitHub Actions workflow YAML for supply-chain and injection risks (mutable action tags, token permissions, pull_request_target pwn requests, script injection) and auto-harden it. Use when writing, reviewing, or merging .github/workflows changes.
---

# GitHub Actions Security Audit

When a workflow file is created or changed:

1. Run `audit_workflow` on the YAML before committing.
2. Fix critical/serious findings: pin actions to full commit SHAs (use `pinning_plan` for the `gh api` resolve commands — never invent a SHA), set top-level `permissions: contents: read`, move `${{ github.event.* }}` out of `run:` into `env:`.
3. Never check out PR head code under `pull_request_target`.
4. Use `harden_workflow` for the mechanical patches, then apply its manual TODOs.
5. Re-audit and report the score change with `compare_workflows`.
