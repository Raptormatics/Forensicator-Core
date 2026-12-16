/** Comments on a report, anchored to the text they quote.
 *  GET   every comment (threads and replies)
 *  POST  { quote, prefix?, suffix?, body } a new thread on the quoted text, or { parentId, body } a reply.
 *  Commenting never changes the report, so it works while the report is in review. */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { isClosed } from "@/lib/evidence/access";
import { loadReport } from "@/lib/report-studio/access";

export const dynamic = "force-dynamic";

type Params = { params: Promise<{ reportId: string }> };

export async function GET(req: NextRequest, props: Params) {
  const { reportId } = await props.params;
  const l = await loadReport(req, reportId);
  if (l instanceof NextResponse) return l;
  const rows = await prisma.caseReportComment.findMany({ where: { reportId }, orderBy: { createdAt: "asc" } });
  const users = await prisma.user.findMany({ where: { id: { in: [...new Set(rows.flatMap((r) => [r.authorId, r.resolvedById]).filter((x): x is string => !!x))] } }, select: { id: true, name: true, email: true } });
  const name = new Map(users.map((u) => [u.id, u.name || u.email]));
  return NextResponse.json({
    comments: rows.map((r) => ({ ...r, author: name.get(r.authorId) ?? null, resolvedBy: r.resolvedById ? name.get(r.resolvedById) ?? null : null, mine: r.authorId === l.who.actor.id })),
    canComment: !isClosed(l.kase) && l.report.status !== "final",
  });
}

const clip = (v: unknown, n: number) => (typeof v === "string" ? v.slice(0, n) : null);

export async function POST(req: NextRequest, props: Params) {
  const { reportId } = await props.params;
  const l = await loadReport(req, reportId, { comment: true });
  if (l instanceof NextResponse) return l;
  const b = await req.json().catch(() => ({}));
  const body = typeof b.body === "string" ? b.body.trim() : "";
  if (!body) return NextResponse.json({ error: "Write the comment." }, { status: 400 });
  if (body.length > 4000) return NextResponse.json({ error: "Comments are limited to 4000 characters." }, { status: 400 });
  let parentId: string | null = null;
  if (typeof b.parentId === "string") {
    const parent = await prisma.caseReportComment.findFirst({ where: { id: b.parentId, reportId } }).catch(() => null);
    if (!parent) return NextResponse.json({ error: "Comment not found" }, { status: 404 });
    parentId = parent.parentId ?? parent.id;
  } else if (typeof b.quote !== "string" || !b.quote.trim()) {
    return NextResponse.json({ error: "Select the text to comment on." }, { status: 400 });
  }
  const c = await prisma.caseReportComment.create({
    data: {
      reportId, parentId, body, revision: l.report.latestRevision, authorId: l.who.actor.id,
      quote: parentId ? null : clip(b.quote, 1000), prefix: parentId ? null : clip(b.prefix, 60), suffix: parentId ? null : clip(b.suffix, 60),
    },
  });
  if (parentId) await prisma.caseReportComment.updateMany({ where: { id: parentId, resolvedAt: { not: null } }, data: { resolvedAt: null, resolvedById: null } });
  return NextResponse.json({ comment: c }, { status: 201 });
}
