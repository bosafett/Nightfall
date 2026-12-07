"use client";

import { useState } from "react";
import { api } from "@/lib/api/client";
import type { Feed, FeedImport } from "@/lib/api/types";
import { formatDateTime } from "@/lib/format";
import { useAction } from "@/components/ui/useAction";
import { Alert, Badge, Button } from "@/components/ui/primitives";

/** SENTINEL step 3d: public threat-intel feeds. An operator imports a fixed, keyless community feed
 * (botnet / C2 blocklists) into the indicator store on demand — the same trust model as entering an
 * indicator by hand. The ip_value guards still apply (the operator's own, allow-listed and
 * non-routable addresses never become indicators), and feed indicators stay low-confidence until a
 * person assesses them. The API enforces the permission; this only hides the button a role can't use. */
export function Feeds({ ws, feeds, canImport, canManage }: { ws: string; feeds: Feed[]; canImport: boolean; canManage: boolean }) {
  const { busy, error, run } = useAction();
  const [result, setResult] = useState<Record<string, FeedImport>>({});
  const [autoRefresh, setAutoRefresh] = useState<Record<string, boolean>>(
    () => Object.fromEntries(feeds.map((f) => [f.slug, f.auto_refresh])),
  );

  async function importFeed(slug: string) {
    const r = await run(() => api<FeedImport>(`/workspaces/${ws}/sentinel/feeds/${slug}/import`, { method: "POST" }));
    if (r) setResult((prev) => ({ ...prev, [slug]: r }));
  }

  async function toggleAutoRefresh(slug: string, enabled: boolean) {
    const r = await run(() =>
      api<Feed>(`/workspaces/${ws}/sentinel/feeds/${slug}/auto_refresh`, {
        method: "POST",
        body: { enabled },
      }),
    );
    if (r) setAutoRefresh((prev) => ({ ...prev, [slug]: r.auto_refresh }));
  }

  return (
    <div className="space-y-4">
      {error && <Alert>{error}</Alert>}
      <p className="text-sm text-muted">
        Public, keyless threat-intelligence feeds. Importing records each listed address as a SENTINEL indicator
        (low confidence until a person assesses it). Your own, allow-listed and non-routable addresses are never
        recorded. Importing never blocks anything.
      </p>
      <ul className="space-y-2" data-testid="sentinel-feeds">
        {feeds.map((f) => {
          const r = result[f.slug];
          return (
            <li key={f.slug} className="rounded-md border border-border bg-bg p-3">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-medium">{f.name}</span>
                {f.last_status === "ok" && <Badge tone="green">OK</Badge>}
                {f.last_status === "error" && <Badge tone="crimson">Error</Badge>}
                {autoRefresh[f.slug] && <Badge tone="gray">Auto-refresh daily</Badge>}
                <div className="ml-auto flex items-center gap-2">
                  {canManage && (
                    <label className="flex items-center gap-1.5 text-xs text-muted">
                      <input
                        type="checkbox"
                        checked={autoRefresh[f.slug] ?? false}
                        disabled={busy}
                        onChange={(e) => toggleAutoRefresh(f.slug, e.target.checked)}
                      />
                      Auto-refresh daily
                    </label>
                  )}
                  {canImport && (
                    <Button variant="secondary" disabled={busy} onClick={() => importFeed(f.slug)}>
                      {busy ? "Importing…" : "Import now"}
                    </Button>
                  )}
                </div>
              </div>
              <p className="mt-1 text-xs text-muted">{f.description}</p>
              <p className="mt-1 font-mono text-xs text-muted tabular">
                {f.last_run_at
                  ? <>Last run {formatDateTime(f.last_run_at)}{f.last_run_by ? ` by ${f.last_run_by}` : ""} · {f.last_recorded} recorded of {f.last_entries} seen{f.last_status === "error" && f.last_error ? ` · ${f.last_error}` : ""}</>
                  : "Never imported"}
              </p>
              {r && (
                <p className="mt-1 text-xs">
                  {r.status === "ok"
                    ? <span className="text-green-text">Imported: {r.recorded} new indicator(s) of {r.entries} seen.</span>
                    : <span className="text-crimson-text">Import failed: {r.error}</span>}
                </p>
              )}
            </li>
          );
        })}
      </ul>
    </div>
  );
}
