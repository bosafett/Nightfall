import { GhostFeed, GhostHeader } from "@/components/ui/Ghosts";

export default function Loading() {
  return (
    <div aria-busy="true" aria-label="Loading war room">
      <GhostHeader action={false} />
      <div className="grid gap-6 lg:grid-cols-2">
        <GhostFeed rows={6} />
        <GhostFeed rows={6} />
      </div>
    </div>
  );
}
