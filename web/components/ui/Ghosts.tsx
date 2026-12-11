import { Panel, Skeleton, cx } from "./primitives";

/** Reusable loading ghosts shaped like the real layouts, so a route's skeleton
 *  reads as that page materialising through the scan-sweep rather than a block
 *  of grey bars. Each loading.tsx composes these. */

export function GhostHeader({ action = true }: { action?: boolean }) {
  return (
    <div className="mb-6 flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
      <div>
        <Skeleton className="h-8 w-52" />
        <Skeleton className="mt-2.5 h-4 w-80 max-w-full" />
      </div>
      {action && <Skeleton className="h-9 w-32" />}
    </div>
  );
}

/** Pill-shaped filter controls. */
export function GhostFilters({ count = 4 }: { count?: number }) {
  return (
    <div className="mb-4 flex flex-wrap gap-2">
      {Array.from({ length: count }).map((_, i) => (
        <Skeleton key={i} className="h-8 w-24 rounded-md" />
      ))}
    </div>
  );
}

export function GhostTable({ cols, rows = 7 }: { cols: number; rows?: number }) {
  return (
    <Panel>
      <div className="-m-4">
        <div className="flex gap-4 border-b border-border px-4 py-2.5">
          {Array.from({ length: cols }).map((_, c) => (
            <Skeleton key={c} className={cx("h-3", c === 0 ? "flex-[2]" : "flex-1")} />
          ))}
        </div>
        {Array.from({ length: rows }).map((_, r) => (
          <div key={r} className="flex items-center gap-4 border-b border-border px-4 py-3.5 last:border-b-0">
            {Array.from({ length: cols }).map((_, c) => (
              <Skeleton
                key={c}
                className={cx(
                  c === 0 ? "h-3.5 flex-[2]" : c === cols - 1 ? "h-5 w-16 rounded-full" : "h-3.5 flex-1",
                )}
              />
            ))}
          </div>
        ))}
      </div>
    </Panel>
  );
}

export function GhostFeed({ rows = 6 }: { rows?: number }) {
  return (
    <Panel>
      <div className="space-y-5">
        {Array.from({ length: rows }).map((_, i) => (
          <div key={i} className="flex gap-3">
            <Skeleton className="size-8 shrink-0 rounded-full" />
            <div className="flex-1 space-y-2">
              <Skeleton className="h-3.5 w-3/4" />
              <Skeleton className="h-3 w-1/3" />
            </div>
          </div>
        ))}
      </div>
    </Panel>
  );
}
