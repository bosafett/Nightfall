import { GhostHeader, GhostTable } from "@/components/ui/Ghosts";

export default function Loading() {
  return (
    <div aria-busy="true" aria-label="Loading reports">
      <GhostHeader />
      <GhostTable cols={4} rows={6} />
    </div>
  );
}
