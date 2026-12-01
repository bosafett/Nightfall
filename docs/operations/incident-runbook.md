# JANUS incident runbook (operations)

What to do when something goes wrong with the **JANUS platform itself** — a leaked credential, a
bad deploy, a suspected intrusion into the app or its data, a dependency alert. This is the
operator's own runbook; it is separate from the SHIELD incident feature inside the product
(`docs/designs/2026-11-shield-incident-response.md`), which tracks incidents on *monitored* assets.

_Last updated 2026-12-01. Single-operator platform; the owner performs these steps._

## Principles (unchanged under pressure)

- **Defensive only.** Lawful responses to an attack: block at your own firewall, revoke access,
  preserve evidence, report to the source provider's abuse contact and, where warranted, the
  authorities (e.g. FBI IC3). Never hack back.
- **A human authorizes consequential actions.** Rotating a production secret, restoring a
  database, or changing hosting is an owner action, done deliberately.
- **Preserve evidence first.** The audit log (CHRONICLE) and evidence store (BLACK BOX) are
  append-only — do not delete or truncate them during an incident. Export before you change
  anything you might need to explain later.

## The three places JANUS lives

| System | Holds | Protect with |
|---|---|---|
| **GitHub** (`bosafett/Nightfall`) | Source, CI, deploy trigger | Account 2FA; branch protection (`branch-protection.md`) |
| **Vercel** | Hosting, environment variables (secrets), deploy history | Account 2FA; who can deploy |
| **Neon** | Postgres 16 data | Account 2FA; connection strings; point-in-time restore |

JANUS cannot put a sensor on Vercel or Neon; those rely on their own account security. Two-factor
on GitHub, Vercel and Neon is the backstop for everything below.

## First 15 minutes (any incident)

1. **Write down** what you saw, when, and where (keep a timestamped note; it becomes the record).
2. **Scope it:** which system — GitHub, Vercel, Neon, the app, a dependency?
3. **Contain before you investigate** if access may be live (see the playbooks).
4. **Preserve evidence:** export the relevant audit range (CHRONICLE) and any logs; do not delete.
5. Only then **investigate and recover.**

## Playbooks

### A. Suspected credential or token leak

Identify which secret, then rotate it. Secrets live in **Vercel → Project → Settings →
Environment Variables** (production scope). After changing one, redeploy so the new value is
picked up.

| Secret (env) | Blast radius | Rotation |
|---|---|---|
| `NIGHTFALL_DATABASE_URL` / `NIGHTFALL_WORKER_DATABASE_URL` | DB access as the app/worker role | Rotate the Neon role password; update the env; redeploy |
| `NIGHTFALL_MIGRATION_DATABASE_URL` | Schema-owner DB access | Rotate the Neon owner password; update the env |
| `NIGHTFALL_ADMIN_PASSWORD` | Admin CLI | Set a new value; update the env |
| `NIGHTFALL_CRON_SECRET` | Internal worker/drain endpoints | Generate a new random value; update the env; redeploy |
| `NIGHTFALL_SECRET_KEY` | **High — encrypts stored 2FA (TOTP) secrets** | **Not a bare swap.** Changing it makes every stored TOTP secret undecryptable, so 2FA breaks for all users. Rotate only with a re-encryption step (decrypt-with-old, encrypt-with-new) or a planned 2FA re-enrolment. Treat as a scheduled change, not a reflex. |
| `NIGHTFALL_PROFILE_B_PRIVATE_KEY` | Profile B worker identity | Regenerate the keypair; update both halves |
| A GitHub token / Vercel token / Neon string that leaked outside the app | Provider access | Revoke in that provider's dashboard and reissue |

Note: **session and auth tokens are stored only as SHA-256 hashes** and **passwords are hashed** —
a database read does not expose them in the clear. If sessions themselves are suspect, invalidate
them (playbook B).

### B. Suspected unauthorized access to the app or data

1. **Contain.** Revoke active sessions (delete rows in `sessions`, or via the admin tooling);
   rotate the leaked credential from playbook A; if a bad actor can deploy, remove their Vercel
   and GitHub access first.
2. **Investigate.** Read the audit log (CHRONICLE) for the window — sign-ins, mutations, who did
   what. SHIELD sign-in alerts (phase 1) and intrusion alerts (phase 2) may already show it.
3. **Recover.** Reset affected credentials; if data was altered, use playbook D; confirm 2FA is
   intact for owner/admin.
4. **Report** to the relevant provider's abuse contact and, if warranted, the authorities. Do not
   retaliate.

### C. Bad deploy or regression

- **Fast path:** Vercel → Deployments → the last known-good production deployment → **Promote /
  Rollback**. This serves the previous build immediately.
- **Durable fix:** `git revert` the offending commit on a branch, let CI pass, then merge to
  `main`; Vercel builds the corrected version.
- If the bad deploy ran a migration, see playbook D before rolling code back — code and schema must
  stay compatible.

### D. Database incident (data loss, bad migration, corruption)

- Neon keeps history: **Neon → Branches → Restore / point-in-time** to a timestamp before the
  incident. Prefer restoring to a new branch and verifying before repointing production.
- Migrations apply on production start (Vercel auto-migrate). A migration is **not** auto-pushed —
  it ships only when the owner approves. If a migration is implicated, pin the previous image and
  restore the DB to its matching point, then roll forward deliberately.
- Never edit data by hand during an incident without a backup of the current state first.

### E. Dependency vulnerability (Dependabot or an advisory)

1. Triage: is the vulnerable package actually reachable in JANUS? Note severity.
2. Take the Dependabot PR (or bump manually), let CI prove it, merge to `main`, deploy.
3. If no fix exists yet, assess exposure and mitigate (disable the path, pin, or accept-with-note).

## After any incident

- Rotate anything that was exposed; confirm 2FA across GitHub, Vercel, Neon.
- Write a short post-incident note: what happened, blast radius, what fixed it, what to change so
  it can't recur. Keep it with the audit export.
- Feed durable lessons back into this runbook and the roadmap's operational-safeguards track.

## Honest limits

JANUS sees only what its sensors and audit trail see; an intruder who trips no rule is not
detected. This runbook reduces blast radius and time-to-recover — it is not a guarantee. Backups,
provider 2FA, and least-privilege access are the foundation it stands on.
