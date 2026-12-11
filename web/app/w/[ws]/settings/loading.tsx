import { GhostCards, GhostHeader } from "@/components/ui/Ghosts";

export default function Loading() {
  return (
    <div aria-busy="true" aria-label="Loading settings">
      <GhostHeader action={false} />
      <GhostCards cols={1} count={3} />
    </div>
  );
}
