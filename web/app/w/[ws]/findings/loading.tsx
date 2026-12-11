import { GhostFilters, GhostHeader, GhostTable } from "@/components/ui/Ghosts";

export default function Loading() {
  return (
    <div aria-busy="true" aria-label="Loading findings">
      <GhostHeader action={false} />
      <GhostFilters count={5} />
      <GhostTable cols={6} rows={8} />
    </div>
  );
}
