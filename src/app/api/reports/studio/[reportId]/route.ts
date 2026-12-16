/**
 * GET    /api/reports/studio/[reportId] — the report, the content to open (autosaved working
 *        copy when current, else the latest revision) and its revisions.
 * PATCH  /api/reports/studio/[reportId] { title } — rename.
 * DELETE /api/reports/studio/[reportId] — delete a report that is not final.
 */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { isClosed, jsonSafe } from "@/lib/evidence/access";
import { currentContent, loadReport, lockedReason } from "@/lib/report-studio/access";
import { finalisePolicy, reviewInfo } from "@/lib/report-studio/review";
import { templateById } from "@/lib/report-studio/templates";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ reportId: string }> };

export async function GET(req: NextRequest, props: Params) {
  const { reportId } = await props.params;
  const l = await loadReport(req, reportId);
  if (l instanceof NextResponse) return l;
  const [{ content, fromWorking }, revisions, finals, review, policy, openComments] = await Promise.all([
    currentContent(l.report),
    prisma.caseReportRevision.findMany({ where: { reportId }, orderBy: { number: "desc" }, select: { number: true, comment: true, createdById: true, createdAt: true, aiAssisted: true } }),
    prisma.caseReportFinal.findMany({ where: { reportId }, orderBy: { version: "desc" } }),
    reviewInfo(l.who.actor, l.report),
    finalisePolicy(l.who.actor, l.report),
    prisma.caseReportComment.count({ where: { reportId, parentId: null, resolvedAt: null } }),
  ]);
  const finalExports = finals.length ? await prisma.caseReportExport.findMany({ where: { finalId: { in: finals.map((f) => f.id) } }, select: { finalId: true, format: true, sha256: true, evidenceItemId: true, sizeBytes: true } }) : [];
  const items = finalExports.length ? await prisma.evidenceItem.findMany({ where: { id: { in: finalExports.map((e) => e.evidenceItemId).filter((x): x is string => !!x) } }, select: { id: true, name: true } }) : [];
  const itemName = new Map(items.map((i) => [i.id, i.name]));
  const users = await prisma.user.findMany({ where: { id: { in: [...new Set([...revisions.map((r) => r.createdById), l.report.workingById, ...finals.flatMap((f) => [f.finalizedById, f.approvedById])].filter((x): x is string => !!x))] } }, select: { id: true, name: true, email: true } });
  const name = new Map(users.map((u) => [u.id, u.name || u.email]));
  const { workingContent: _w, ...report } = l.report;
  return NextResponse.json(jsonSafe({
    report: { ...report, templateName: templateById(report.template)?.name ?? report.template, workingBy: report.workingById ? name.get(report.workingById) ?? null : null },
    content, fromWorking,
    revisions: revisions.map((r) => ({ ...r, createdBy: name.get(r.createdById) ?? null })),
    case: { id: l.kase.id, caseSeq: l.kase.caseSeq, title: l.kase.title, closed: isClosed(l.kase) },
    readOnly: isClosed(l.kase) || !!lockedReason(l.report.status),
    lockedReason: isClosed(l.kase) ? null : lockedReason(l.report.status),
    finals: finals.map((f) => ({
      version: f.version, revision: f.revision, finalizedAt: f.finalizedAt, finalizedBy: name.get(f.finalizedById) ?? null,
      approvedBy: f.approvedById ? name.get(f.approvedById) ?? null : null, folderId: f.folderId, note: f.note,
      files: finalExports.filter((e) => e.finalId === f.id).map((e) => ({ format: e.format, sha256: e.sha256, sizeBytes: e.sizeBytes, itemId: e.evidenceItemId, name: e.evidenceItemId ? itemName.get(e.evidenceItemId) ?? null : null })),
    })),
    review,
    canFinalise: policy.allowed ? { allowed: true } : policy,
    openComments,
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
