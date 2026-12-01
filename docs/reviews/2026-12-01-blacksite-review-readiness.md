# BLACKSITE independent-review readiness (cover note)

Hand this, with the packet, to an independent reviewer. It says what the review is for, what is
ready, and the few items still open. It is not itself a review and changes no switch.
_Prepared 2026-12-01 at `5cfa2e4`._

## What the review unlocks

An **independent** review of the BLACKSITE security foundation (JANUS Phase 1), recorded in
`docs/reviews/`, is what the owner references in `NIGHTFALL_BLACKSITE_REVIEW_REF` to run lab
execution on an independent footing (decision **D4**). It replaces the temporary self-review mode
now in effect.

- **Reviewer:** someone who did not build the system and is not the owner or a second account of
  the owner (`packets/README.md`).
- **Packet:** `docs/reviews/packets/1-blacksite.md` — claims, where each is enforced, the test that
  proves it, and the hand checks. Covers WARPATH too.
- **Prior AI draft to verify, not trust:** `docs/reviews/2026-11-blacksite-authorization-model.md`
  (findings F1–F8).
- **Commit to review:** `5cfa2e4` (`main`, 2026-12-01). Suites at this commit: 53 passed
  (`test_blacksite`, `test_blacksite_ui`, `test_lab`, `test_warpath`, `test_tool_runner`).

## Current state

- **Self-review (owner, 2026-11-08):** *Approved with conditions* —
  `docs/reviews/2026-11-08-blacksite-self-review.md`. Not independent. BLACKSITE currently runs
  under temporary self-review mode, which switches off by **2027-01-31** (or when an independent
  reference is recorded, or `NIGHTFALL_SELF_REVIEW_UNTIL` is unset).
- **Isolation re-verified at `5cfa2e4`:** the SHIELD v4, SENTINEL and canary-token work added since
  the packet was first prepared (`993b31a`) adds no lab-execution path and no grant to the two lab
  database roles (`nightfall_blacksite`, `nightfall_lab_worker`). See packet §0.1 and the §3.6
  queries.

## Open items for the reviewer to resolve or attest

| Ref | Item | State going in | What the reviewer does |
|---|---|---|---|
| **D4** | Independent sign-off itself | The gate; not yet done | Work the packet; record Approved / with conditions / not, and the switch reference |
| **R1** (Low) | Lab-worker egress limited ports, not destinations | **Fixed in code** (`3288084`); seen on the lab machine 2026-11-16; **a lab run through the new firewall not yet observed** | On the lab machine, confirm the firewall refuses `5432` to a non-database address and watch one lab run complete through it (packet §3.1); say whether condition 1 closes |
| **D1** | Single-operator authorization (finding F2) | Recorded decision, enforced | Confirm one owner approves their own request with fresh 2FA; two accounts are never treated as independent authorization (packet §3.5, arch review §17) |
| **D3** | Host-only lab boundary; the hosted app is not an execution gateway | Recorded decision, enforced | Confirm the hosted role can read but not act on lab work; the listener is loopback-only (packet B2, B4; §3.2) |
| **F7** (Low) | Audit trail alterable with the DB-owner credential | Partly addressed (hash-chained export + comparison) | Judge whether it is sufficient (packet §4) |

## What the owner still provides

- A session on the **lab machine** (in person, screen share or SSH) for the §3 hand checks. No Neon
  or Vercel credentials, password or TOTP secret are needed or shared.
- For **R1**: perform one real lab run through the current egress firewall so the reviewer can
  observe it — this is the one self-review condition that a machine-free review can't close.

## Deliverable

The reviewer copies the report template (`packets/README.md`) to
`docs/reviews/YYYY-MM-DD-blacksite-review.md`, fills it in, and gives a switch reference. The owner
then records that reference in `NIGHTFALL_BLACKSITE_REVIEW_REF` and notes in the roadmap that
BLACKSITE is independently reviewed. Nothing here is switched on by this document.
