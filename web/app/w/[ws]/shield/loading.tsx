import { GhostCards, GhostHeader } from "@/components/ui/Ghosts";

export default function Loading() {
  return (
    <div aria-busy="true" aria-label="Loading shield">
      <GhostHeader action={false} />
      <GhostCards cols={5} count={5} />
      <div className="mt-6">
        <GhostCards cols={2} count={2} />
      </div>
    </div>
  );
}
