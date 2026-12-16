/** Loading a report for a Report Studio route, with the case's access rules (as the Evidence
 *  Store: other organizations' reports are not found; Enterprise read-only roles can read and
 *  export, not edit; closed cases are read-only). */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { evidenceActor, caseFor, isClosed } from "@/lib/evidence/access";

export async function loadReport(req: NextRequest, reportId: string, opts: { write?: boolean } = {}) {
  const who = await evidenceActor(req, opts);
  if (who instanceof NextResponse) return who;
  const report = await prisma.caseReport.findUnique({ where: { id: reportId } }).catch(() => null);
  if (!report) return NextResponse.json({ error: "Report not found" }, { status: 404 });
  const kase = await caseFor(who.actor, report.caseId);
  if (kase instanceof NextResponse) return NextResponse.json({ error: "Report not found" }, { status: 404 });
  if (opts.write && isClosed(kase)) return NextResponse.json({ error: "This case is closed: its reports can be read and exported, not changed." }, { status: 403 });
  if (opts.write && report.status === "final") return NextResponse.json({ error: "This report is final. Start a new version to change it." }, { status: 409 });
  return { who, report, kase };
}

/** The content to open: the autosaved working copy when it is based on the latest revision. */
export async function currentContent(report: { id: string; latestRevision: number; workingContent: unknown; workingBase: number | null }) {
  if (report.workingContent && report.workingBase === report.latestRevision) return { content: report.workingContent, fromWorking: true };
  const rev = await prisma.caseReportRevision.findUnique({ where: { reportId_number: { reportId: report.id, number: report.latestRevision } } });
  return { content: rev?.content ?? null, fromWorking: false };
}
