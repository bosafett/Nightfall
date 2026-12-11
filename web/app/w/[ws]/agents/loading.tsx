import { GhostHeader, GhostTable } from "@/components/ui/Ghosts";

export default function Loading() {
  return (
    <div aria-busy="true" aria-label="Loading agents">
      <GhostHeader />
      <GhostTable cols={5} rows={8} />
    </div>
  );
}
