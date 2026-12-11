import { GhostHeader, GhostTable } from "@/components/ui/Ghosts";

export default function Loading() {
  return (
    <div aria-busy="true" aria-label="Loading exercises">
      <GhostHeader />
      <GhostTable cols={4} rows={8} />
    </div>
  );
}
