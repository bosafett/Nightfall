# SHIELD v3 phase 4: deception and decoys (scoping for a go/no-go decision)

Status: **decision recorded 2026-12-01 (owner: "option 1 only") — option 1 (canary tokens / tripwires) approved
to build; options 2 and 3 declined. Not yet started; its ingest table is a migration, held until the owner
approves the push.** This document exists so the owner can make the explicit decision §11.3 of the v3 design
reserves for phase 4; that decision is now recorded in §9. Direction: `docs/JANUS_DIRECTION.md`. Parent design:
`docs/designs/2026-11-shield-v3-intrusion-detection.md` (§8 limits, §11.2 the deception bullet, §11.3 phase plan,
§11.4 unchanged guardrails). _Written 2026-12-01._

## 1. Why this is gated, and what this document is for

Every other SHIELD phase observes the owner's own systems or acts at the owner's own firewall. Phase 4 is the one
part that **stands up new services for an attacker to reach**. That is a different kind of risk — an outward-facing
attack surface the owner did not have before — so the parent design froze it behind "its own scoping and an
explicit decision" rather than folding it into the phase plan.

This document does the scoping. It is **not** an implementation plan and it introduces no schema. It lays out what
deception would add, the honest risks, the three guardrails that are non-negotiable, the decisions only the owner
can make, and a recommendation. Building anything waits on a recorded decision in §9.

## 2. What deception would add that JANUS does not already have

SHIELD today sees attacks that trip a rule (CrowdSec, §phase 2) or that change a machine's state (osquery, v4). It
does not manufacture **high-confidence signal**: a decoy has no legitimate users, so *any* interaction with it is
hostile by definition. That is its one real value — it turns "maybe suspicious" into "certainly hostile" with
almost no false positives, and feeds those observations to SENTINEL as indicators (an attacker IP, a tool
fingerprint, an ATT&CK technique) the same way AEGIS and the sensor already do.

What it is **not** for: it is not offense, not a trap that runs code on a visitor, not attribution-as-authorization,
and not a route to touch anyone else's systems. Those are ruled out in §4 and are not on the table.

## 3. The spectrum, cheapest/safest first

Deception is not one thing. From lowest risk to highest:

1. **Canary tokens / tripwires (no service).** Planted artifacts that phone home only to JANUS when *used* — a fake
   AWS key in a config file, a decoy document with a tracking URL, a bait DNS name, a honeytable row. There is **no
   listening service and no new attack surface**; the alert fires from the owner's own infrastructure when the bait
   is touched. This gives most of the detection value at almost none of the risk.
2. **Low-interaction decoys (emulated services).** A process that answers on a port with a banner and logs the
   attempt, but never grants a shell, a filesystem or real credentials (e.g. OpenCanary-style). Small attack
   surface: the decoy emulates, it does not run what the attacker sends.
3. **High-interaction honeypots (real sandboxed systems).** A real but confined OS/service the attacker can
   actually operate inside. Richest observation, **highest risk** — it is a real machine an adversary gets a
   foothold on, and the burden of keeping it from becoming a pivot is continuous.

## 4. Non-negotiable guardrails (carried from the parent design §11.2/§11.4, restated)

These bound any option in §3 and do not move:

- **Owner-authorized infrastructure only**, isolated from production with **no route into it** — not into the
  Vercel app, not into Neon, not into the owner's real networks. A decoy that can reach production is a liability,
  not a defense.
- **Never run attacker-supplied code**, and **never capture or store plaintext credentials**. Payloads are recorded
  up to a size cap as opaque evidence (for SENTINEL/BLACK BOX), never interpreted or executed; anything that looks
  like a secret is dropped or hashed, never stored in the clear.
- **Defensive only.** A decoy observes and alerts. It never strikes back, never exploits the visitor, never pivots
  outward. Deception feeds SENTINEL and the Intrusion Detection UI; it does **not** get its own path to block —
  blocking still runs only through the existing GUARD authorization with its allow list, caps, trial week and kill
  switch.
- **No paid services, repo stays public, production unchanged.** Same as every phase.
- **A person authorizes consequential actions.** Standing up or tearing down a decoy is an owner action with an
  audit entry; an agent may recommend, never execute.

## 5. The real risks, stated plainly

- **New attack surface.** This is the whole reason it is gated. Options 2 and especially 3 put a service on the
  internet whose job is to attract attackers. If it is compromised beyond its sandbox it becomes a platform for
  harming third parties — which is the owner's liability. Option 1 (tokens) does not have this risk.
- **Single-operator burden.** A high-interaction honeypot is a standing commitment: patching, watching, and
  containing it. For a one-person platform that burden is the dominant cost, and it never stops.
- **Data handling.** Captured traffic can contain malware samples and other people's data. It must be isolated,
  retention-limited, and access-controlled (reuse BLACK BOX evidence handling), never casually downloaded.
- **Low marginal value over what exists.** SENTINEL already aggregates high-confidence indicators from the sensor,
  AEGIS and host monitoring. A decoy adds signal, but for a single operator defending their own assets the
  incremental detection is modest next to the standing risk of options 2–3.

## 6. If built: how it would fit the existing architecture (sketch only)

No schema is proposed here; this is to show it *can* integrate cheaply, not to pre-build it.

- A decoy/token is modeled as another **SENTINEL source**, exactly like `aegis_alert` and the sensor — an
  interaction becomes a sighting on an indicator, with first/last-seen, confidence and ATT&CK mapping.
- Interactions surface in the existing **Intrusion Detection UI** and can be linked to an incident; correlation
  reuses SENTINEL step 3b.
- Tokens (option 1) need no new infrastructure at all — they are owner-planted artifacts plus one
  ingest endpoint, RLS-scoped, bearer-authenticated like the sensor API, with its own revocable key.
- Deployment of any *service* (options 2–3) is owner-run on isolated infrastructure, like the Profile B worker and
  the janus-sensor — never on Vercel/Neon, which §8 already says cannot host a sensor.

## 7. What this explicitly will not do

No hacking back, no exploiting a visitor, no code execution on anyone, no plaintext credential capture, no decoy
with a route into production, no attribution treated as authorization, no customer systems, no paid infrastructure,
and no automatic blocking path that bypasses GUARD's existing authorization and safeguards.

## 8. Recommendation

**Conditional, staged, and conservative.** In order:

1. **Recommended now (if anything): option 1 — canary tokens / tripwires only.** It delivers the core value
   (high-confidence, near-zero-false-positive signal into SENTINEL) with no new listening service and no new attack
   surface, and it fits the existing SENTINEL-source model with one ingest endpoint. It is a small, in-scope,
   low-risk build.
2. **Defer option 2 (low-interaction decoys)** until there is a concrete need and an isolated host identified. It is
   defensible but adds a real surface and operational load that option 1 avoids.
3. **Do not build option 3 (high-interaction honeypots)** for a single-operator platform. The standing
   containment burden and third-party-pivot liability outweigh the marginal observation for this use case. Revisit
   only if the threat model changes materially.

If the owner's answer is "none of this is worth it right now," that is also a valid and defensible outcome:
deception is the lowest-ROI SHIELD phase for a solo defender, and declining it loses no capability that SENTINEL
and the sensors do not already approximate.

## 9. Owner decision (to be recorded here before any build)

1. **Go / no-go, and how far:** option 1 only (recommended), options 1–2, all three, or none.
2. **If a service (option 2/3): which isolated owner-controlled host**, confirmed to have no route into production,
   Neon, or the owner's real networks.
3. **Engine:** proven open-source, emulation-only (recommended) vs anything custom.
4. **Retention and access** for captured interaction data (proposed: reuse BLACK BOX evidence handling, with a
   short default retention and owner-only access).

**Decision recorded 2026-12-01 (owner):**

1. **Go/no-go:** **option 1 only** — canary tokens / tripwires. Option 2 (low-interaction decoys) deferred;
   option 3 (high-interaction honeypots) declined.
2. **Isolated host:** not applicable — option 1 stands up no service.
3. **Engine:** not applicable to tokens; the ingest side is a JANUS endpoint, no third-party engine.
4. **Retention and access:** reuse BLACK BOX evidence handling, short default retention, owner-only access
   (to be confirmed when the build is scoped).

Build scope for option 1: canary-token definitions and an RLS-scoped, bearer-authenticated ingest endpoint
(like the sensor API, with a revocable key), each interaction recorded as a SENTINEL source sighting. It needs
one migration, which is held until the owner approves the push.

## 10. As built: option 1 (2026-12-01, migration 0031, held for approval)

Built and tested; the migration is held locally until the owner approves the push.

- **Tables (migration 0031).** `shield_canary_tokens` (one row per planted token; the value is a credential,
  shown once, only its sha256 stored; revocable, never deleted) and `shield_canary_hits` (append-only, one row per
  trip, source address and a short context kept, raw size-capped and never interpreted). Both are RLS tenant-scoped
  and truncate with the workspace. `nf_canary_authenticate(bytea)` resolves a live token by hash with no session
  context (mirrors `nf_sensor_authenticate`). The `sentinel_sightings` source set gains `canary_hit`.
- **No new attack surface (the §3 premise).** JANUS stands up **no** public, attacker-facing endpoint. A trip is
  reported by the owner's own infrastructure to `POST /api/sensor/canary/trip`, authenticated by the token value as
  a bearer credential (the key-auth, CSRF-exempt family). An earlier draft added a public bait-URL endpoint; it was
  removed because it contradicted this premise and the recorded scope. A `url`-kind token is a category label — the
  owner's own reverse proxy or log pipeline detects the fetch and reports it through the bearer endpoint.
- **SENTINEL.** A trip with a globally-routable source address becomes an `ip` indicator with a `canary_hit`
  sighting (extraction reuses the existing `ip_value` guards: allow-listed and non-routable addresses are never
  indicators). A trip with no routable address is still recorded as a hit; it just produces no indicator.
- **Safeguards.** Owner + fresh two-factor registers and revokes; admins read. Rapid repeats from the same source
  on the same token are coalesced into one row within a short window, so a token value in hostile hands can't
  inflate the log without bound. Nothing here blocks, opens an incident, or changes a machine — blocking still runs
  only through GUARD with its own authorization and safeguards. Every action is an audit entry.
- **UI.** A "Canary tokens" panel on the Intrusion Detection page: create (owner), list with trip counts, view a
  token's trips, revoke (owner).
- **Not built:** options 2 and 3 (per the decision). Not yet run end to end against a real planted token on the lab
  host; the pure logic and the API are covered by `api/tests/test_shield_canary.py`.
