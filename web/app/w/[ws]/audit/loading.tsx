import { GhostFeed, GhostHeader } from "@/components/ui/Ghosts";

export default function Loading() {
  return (
    <div aria-busy="true" aria-label="Loading audit log">
      <GhostHeader />
      <GhostFeed rows={7} />
    </div>
  );
}
