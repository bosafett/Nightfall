import type { Metadata } from "next";
import { apiGet } from "@/lib/api/server";
import type { CanaryToken, Incident, IntrusionView, Project } from "@/lib/api/types";
import { can } from "@/lib/labels";
import { membership } from "@/lib/workspace";
import { Intrusion } from "@/components/shield/Intrusion";
import { Canary } from "@/components/shield/Canary";
import { PageHeader, Panel } from "@/components/ui/primitives";

export const metadata: Metadata = { title: "Intrusion Detection" };

export default async function IntrusionPage({ params }: { params: Promise<{ ws: string }> }) {
  const { ws } = await params;
  const [view, me, projects, incidents] = await Promise.all([
    apiGet<IntrusionView>(`/workspaces/${ws}/shield/intrusion`), membership(ws),
    apiGet<Project[]>(`/workspaces/${ws}/projects`),
    apiGet<Incident[]>(`/workspaces/${ws}/incidents?state=in_progress`),
  ]);
  const isAdmin = can.manageIncidents(me.role);
  const canaryTokens = isAdmin
    ? await apiGet<CanaryToken[]>(`/workspaces/${ws}/shield/canary-tokens`)
    : [];
  return (
    <>
      <PageHeader title="Intrusion Detection"
        subtitle="CrowdSec sensors on machines you run. GUARD blocks single addresses automatically only under the standing authorization you record; every block expires and can be lifted." />
      <Intrusion ws={ws} view={view} isOwner={me.role === "owner"} isAdmin={isAdmin} canAct={can.editFindings(me.role)}
        projects={projects} incidents={incidents} />
      <Panel title="Canary tokens" className="mt-6">
        <Canary ws={ws} tokens={canaryTokens} isOwner={me.role === "owner"} isAdmin={isAdmin} />
      </Panel>
    </>
  );
}
