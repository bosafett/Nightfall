import { GhostHeader, GhostTable } from "@/components/ui/Ghosts";
import { Skeleton } from "@/components/ui/primitives";

export default function Loading() {
  return (
    <div aria-busy="true" aria-label="Loading indicators">
      <GhostHeader action={false} />
      <Skeleton className="mb-4 h-20 w-full rounded-lg" />
      <GhostTable cols={7} rows={8} />
    </div>
  );
}
