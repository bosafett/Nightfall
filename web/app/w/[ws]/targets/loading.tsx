import { GhostHeader, GhostTable } from "@/components/ui/Ghosts";

export default function Loading() {
  return (
    <div aria-busy="true" aria-label="Loading targets">
      <GhostHeader />
      <GhostTable cols={5} rows={8} />
    </div>
  );
}
