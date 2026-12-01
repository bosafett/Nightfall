# Branch protection for `main` (operations)

A checklist for protecting the `main` branch of `bosafett/Nightfall`. These are configured in the
**GitHub UI** (Settings → Branches / Rules) — JANUS cannot set them for you; this is the owner's
side. _Last updated 2026-12-01._

## Context: how this repo is worked

Development happens on a working branch; changes reach `main` by a reviewed, deliberate push once
CI is green and (for migrations) the owner has approved. The settings below protect `main` without
blocking that solo workflow.

## Recommended ruleset for `main`

- **Require status checks to pass before merging** — select the CI checks from
  `.github/workflows/ci.yml` (API tests/lint/types, web typecheck/lint/unit, the OpenAPI-sync
  check, e2e). This is the most valuable single setting: it stops a red build from landing on
  `main`, which is what Vercel deploys to production.
- **Require branches to be up to date before merging** — avoids merging against stale `main`.
- **Block force pushes** to `main` — history on `main` stays append-only.
- **Block deletions** of `main`.
- **Require linear history** — keeps `main` readable (the workflow already fast-forwards).
- **Include administrators** — apply the rules to the owner too, so a tired late-night push can't
  bypass CI. (Toggle off only for a genuine break-glass, then back on.)

## Optional, situational

- **Require a pull request before merging** (with 0 or 1 approvals): right the moment a second
  contributor joins. For a true single operator it adds friction without a second reviewer, so it
  is optional today — but required-status-checks via PR is the cleanest way to enforce CI, so
  consider a PR-based flow even solo.
- **Require signed commits**: good hygiene; adopt if commit signing is set up.
- **Require conversation resolution**: useful once PRs are in use.

## Break-glass

If a protection ever blocks an urgent, legitimate fix: make the change on a branch, let CI pass,
and merge — the protections are designed not to block that. Only disable a rule as a last resort,
record why in the incident note (`incident-runbook.md`), and re-enable it immediately after.

## Why this is on the roadmap

Branch protection is one of the roadmap's operational safeguards (owner's side). It pairs with
Dependabot (`.github/dependabot.yml`), backups + tested restore (Neon), and 2FA across GitHub,
Vercel and Neon. None of these live in application code; they are account and repository settings
the owner maintains.
