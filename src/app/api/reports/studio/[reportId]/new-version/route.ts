/** POST /api/reports/studio/[reportId]/new-version — a final report becomes a draft again, to
 *  be changed and finalised as the next version. The final versions and their stored exports
 *  stay as they are. */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { evidenceActor, isClosed } from "@/lib/evidence/access";
import { loadReport } from "@/lib/report-studio/access";

export const dynamic = "force-dynamic";

type Params = { params: Promise<{ reportId: string }> };

export async function POST(req: NextRequest, props: Params) {
  const { reportId } = await props.params;
  const writer = await evidenceActor(req, { write: true });
  if (writer instanceof NextResponse) return writer;
  const l = await loadReport(req, reportId);
  if (l instanceof NextResponse) return l;
  if (isClosed(l.kase)) return NextResponse.json({ error: "This case is closed: reopen it to change its reports." }, { status: 403 });
  const r = await prisma.caseReport.updateMany({ where: { id: reportId, status: "final" }, data: { status: "draft" } });
  if (r.count === 0) return NextResponse.json({ error: "Only a final report can start a new version." }, { status: 409 });
  await prisma.auditLog.create({
    data: {
      actorId: l.who.actor.id, actorEmail: l.who.actor.email, actorIp: l.who.custody.ip, action: "report_new_version",
      resourceType: "case_report", resourceId: reportId, organizationId: l.kase.organizationId,
      metadata: { caseId: l.kase.id, title: l.report.title, fromRevision: l.report.latestRevision } as never,
    },
  });
  return NextResponse.json({ ok: true });
}
