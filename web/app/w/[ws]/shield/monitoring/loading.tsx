import { GhostCards, GhostHeader } from "@/components/ui/Ghosts";

export default function Loading() {
  return (
    <div aria-busy="true" aria-label="Loading monitoring">
      <GhostHeader />
      <GhostCards cols={2} count={2} />
    </div>
  );
}
