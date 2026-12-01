"use client";

import { useState } from "react";
import { api } from "@/lib/api/client";
import type { CanaryCreated, CanaryHit, CanaryToken } from "@/lib/api/types";
import { formatDateTime } from "@/lib/format";
import { ConfirmButton } from "@/components/ui/ConfirmButton";
import { useAction } from "@/components/ui/useAction";
import { Alert, Badge, Button, Field, Input, Select } from "@/components/ui/primitives";

const KINDS = ["url", "dns", "file", "aws_key", "honeytable", "custom"] as const;
const kindLabel: Record<string, string> = {
  url: "Web URL", dns: "DNS name", file: "Decoy file", aws_key: "Fake AWS key",
  honeytable: "Honeytable row", custom: "Custom",
};

/** SHIELD v3 phase 4, option 1: canary tokens / tripwires. A token has no legitimate use, so any
 * touch is hostile. Owner + fresh two-factor registers and revokes; admins read. A trip with a
 * routable source address becomes a SENTINEL indicator. No decoy service is stood up and nothing
 * here blocks — this is detection only. The API enforces the roles; this only hides what a role
 * can't do. */
export function Canary({ ws, tokens, isOwner, isAdmin }: {
  ws: string; tokens: CanaryToken[]; isOwner: boolean; isAdmin: boolean;
}) {
  const { busy, error, run } = useAction();
  const base = `/workspaces/${ws}/shield/canary-tokens`;
  const [label, setLabel] = useState("");
  const [kind, setKind] = useState<(typeof KINDS)[number]>("url");
  const [placement, setPlacement] = useState("");
  const [created, setCreated] = useState<CanaryCreated | null>(null);
  const [openId, setOpenId] = useState<string | null>(null);
  const [hits, setHits] = useState<CanaryHit[]>([]);

  if (!isAdmin) {
    return <p className="text-sm text-muted">Only the workspace owner and admins can see canary tokens.</p>;
  }

  const live = tokens.filter((t) => !t.revoked_at);
  const revoked = tokens.filter((t) => t.revoked_at);

  async function viewHits(id: string) {
    if (openId === id) { setOpenId(null); return; }
    const rows = await run(() => api<CanaryHit[]>(`${base}/${id}/hits`), { refresh: false });
    if (rows) { setHits(rows); setOpenId(id); }
  }

  const row = (t: CanaryToken) => (
    <li key={t.id} className="rounded-md border border-border bg-bg p-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium">{t.label}</span>
        <Badge tone="blue">{kindLabel[t.kind] ?? t.kind}</Badge>
        {t.tripped_count > 0
          ? <Badge tone="crimson">Tripped {t.tripped_count}×</Badge>
          : <Badge tone="gray">Never tripped</Badge>}
        {t.revoked_at && <Badge tone="gray">Revoked</Badge>}
        <span className="ml-auto font-mono text-xs text-muted">{t.token_prefix}…</span>
      </div>
      {t.placement && <p className="mt-1 text-xs text-muted">Planted: {t.placement}</p>}
      <p className="mt-1 font-mono text-xs text-muted tabular">
        Created by {t.created_by} {formatDateTime(t.created_at)}
        {t.last_tripped_at && ` · last tripped ${formatDateTime(t.last_tripped_at)}`}
        {t.revoked_at && ` · revoked: ${t.revoked_reason}`}
      </p>
      <div className="mt-2 flex flex-wrap gap-2">
        <Button variant="secondary" disabled={busy} onClick={() => viewHits(t.id)}>
          {openId === t.id ? "Hide trips" : "View trips"}
        </Button>
        {isOwner && !t.revoked_at && (
          <ConfirmButton label="Revoke" title="Revoke this canary token?" confirmLabel="Revoke"
            body="The token stops working at once; any future use of the planted bait is ignored."
            onConfirm={async () => { await run(() => api(`${base}/${t.id}/revoke`, { method: "POST", body: { reason: "Revoked from the Intrusion Detection page" } })); }} />
        )}
      </div>
      {openId === t.id && (
        hits.length === 0
          ? <p className="mt-2 text-xs text-muted">No trips recorded.</p>
          : <ul className="mt-2 space-y-1 text-xs">
              {hits.map((h) => (
                <li key={h.id} className="font-mono text-muted tabular">
                  {formatDateTime(h.observed_at)} · {h.source_ip ?? "source unknown"} · {h.context || "trip"}
                  {h.indicator_recorded && <span className="ml-1"><Badge tone="yellow">indicator</Badge></span>}
                </li>
              ))}
            </ul>
      )}
    </li>
  );

  return (
    <div className="space-y-5">
      {error && <Alert>{error}</Alert>}
      <p className="text-sm text-muted">
        Planted bait with no legitimate use — a web URL, a fake credential, a decoy file. Any touch is hostile and is
        recorded; a trip from a routable address becomes a SENTINEL indicator. Canary tokens never block.
      </p>
      {created && (
        <Alert tone="green">
          <p className="font-medium">Token created — copy it now; it isn’t shown again.</p>
          <p className="mt-1 break-all font-mono text-xs">{created.token}</p>
          <p className="mt-1 text-xs">Plant it, then have your own infrastructure report a touch to <span className="font-mono">POST /api/sensor/canary/trip</span> with this value as a bearer token.</p>
        </Alert>
      )}
      {live.length === 0
        ? <p className="text-sm text-muted">No canary tokens yet.</p>
        : <ul className="space-y-2" data-testid="canary-tokens">{live.map(row)}</ul>}
      {isOwner ? (
        <form className="space-y-3 rounded-md border border-border p-3" onSubmit={async (e) => {
          e.preventDefault();
          const result = await run(() => api<CanaryCreated>(base, { method: "POST", body: { label, kind, placement } }));
          if (result) { setCreated(result); setLabel(""); setPlacement(""); }
        }}>
          <p className="text-sm font-medium">New canary token</p>
          <Field label="Label"><Input value={label} onChange={(e) => setLabel(e.target.value)} placeholder="e.g. Fake AWS key in /etc/app.env" maxLength={100} required /></Field>
          <Field label="Kind">
            <Select value={kind} onChange={(e) => setKind(e.target.value as (typeof KINDS)[number])}>
              {KINDS.map((k) => <option key={k} value={k}>{kindLabel[k]}</option>)}
            </Select>
          </Field>
          <Field label="Where you’ll plant it (optional)" hint="A note for you; it’s never shown to anyone who trips the token.">
            <Input value={placement} onChange={(e) => setPlacement(e.target.value)} maxLength={300} />
          </Field>
          <Button type="submit" disabled={busy || label.trim() === ""}>Create canary token</Button>
        </form>
      ) : <p className="text-xs text-muted">Only the workspace owner creates or revokes canary tokens.</p>}
      {revoked.length > 0 && (
        <details className="text-sm">
          <summary className="cursor-pointer text-muted">Revoked ({revoked.length})</summary>
          <ul className="mt-2 space-y-2">{revoked.map(row)}</ul>
        </details>
      )}
    </div>
  );
}
