import { GhostGraph, GhostHeader } from "@/components/ui/Ghosts";

export default function Loading() {
  return (
    <div aria-busy="true" aria-label="Loading attack graph">
      <GhostHeader />
      <GhostGraph />
    </div>
  );
}
