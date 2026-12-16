/**
 * GET    /api/reports/studio/[reportId] — the report, the content to open (autosaved working
 *        copy when current, else the latest revision) and its revisions.
 * PATCH  /api/reports/studio/[reportId] { title } — rename.
 * DELETE /api/reports/studio/[reportId] — delete a report that is not final.
 */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { isClosed, jsonSafe } from "@/lib/evidence/access";
import { currentContent, loadReport } from "@/lib/report-studio/access";
import { templateById } from "@/lib/report-studio/templates";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ reportId: string }> };

export async function GET(req: NextRequest, props: Params) {
  const { reportId } = await props.params;
  const l = await loadReport(req, reportId);
  if (l instanceof NextResponse) return l;
  const [{ content, fromWorking }, revisions] = await Promise.all([
    currentContent(l.report),
    prisma.caseReportRevision.findMany({ where: { reportId }, orderBy: { number: "desc" }, select: { number: true, comment: true, createdById: true, createdAt: true, aiAssisted: true } }),
  ]);
  const users = await prisma.user.findMany({ where: { id: { in: [...new Set([...revisions.map((r) => r.createdById), l.report.workingById].filter((x): x is string => !!x))] } }, select: { id: true, name: true, email: true } });
  const name = new Map(users.map((u) => [u.id, u.name || u.email]));
  const { workingContent: _w, ...report } = l.report;
  return NextResponse.json(jsonSafe({
    report: { ...report, templateName: templateById(report.template)?.name ?? report.template, workingBy: report.workingById ? name.get(report.workingById) ?? null : null },
    content, fromWorking,
    revisions: revisions.map((r) => ({ ...r, createdBy: name.get(r.createdById) ?? null })),
    case: { id: l.kase.id, caseSeq: l.kase.caseSeq, title: l.kase.title, closed: isClosed(l.kase) },
    readOnly: isClosed(l.kase) || l.report.status === "final",
  }));
}

export async function PATCH(req: NextRequest, props: Params) {
  const { reportId } = await props.params;
  const l = await loadReport(req, reportId, { write: true });
  if (l instanceof NextResponse) return l;
  const body = await req.json().catch(() => ({}));
  const title = typeof body?.title === "string" ? body.title.trim().slice(0, 200) : "";
  if (!title) return NextResponse.json({ error: "Enter a title." }, { status: 400 });
  const report = await prisma.caseReport.update({ where: { id: reportId }, data: { title } });
  return NextResponse.json(jsonSafe({ report: { id: report.id, title: report.title } }));
}

export async function DELETE(req: NextRequest, props: Params) {
  const { reportId } = await props.params;
  const l = await loadReport(req, reportId, { write: true });
  if (l instanceof NextResponse) return l;
  await prisma.caseReport.delete({ where: { id: reportId } });
  return NextResponse.json({ ok: true });
}
