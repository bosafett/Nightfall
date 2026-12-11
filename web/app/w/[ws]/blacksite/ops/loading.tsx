import { GhostCards, GhostHeader } from "@/components/ui/Ghosts";

export default function Loading() {
  return (
    <div aria-busy="true" aria-label="Loading playbooks">
      <GhostHeader />
      <GhostCards cols={2} count={3} />
    </div>
  );
}
