/** PATCH  { body } edits your own comment; { resolved: true|false } resolves or reopens a thread.
 *  DELETE your own comment (a thread's first comment takes its replies with it). */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { loadReport } from "@/lib/report-studio/access";

export const dynamic = "force-dynamic";

type Params = { params: Promise<{ reportId: string; commentId: string }> };

async function load(req: NextRequest, props: Params) {
  const { reportId, commentId } = await props.params;
  const l = await loadReport(req, reportId, { comment: true });
  if (l instanceof NextResponse) return l;
  const c = await prisma.caseReportComment.findFirst({ where: { id: commentId, reportId } }).catch(() => null);
  if (!c) return NextResponse.json({ error: "Comment not found" }, { status: 404 });
  return { l, c };
}

export async function PATCH(req: NextRequest, props: Params) {
  const r = await load(req, props);
  if (r instanceof NextResponse) return r;
  const b = await req.json().catch(() => ({}));
  if (typeof b.resolved === "boolean") {
    if (r.c.parentId) return NextResponse.json({ error: "Resolve the thread, not a reply." }, { status: 400 });
    await prisma.caseReportComment.update({ where: { id: r.c.id }, data: b.resolved ? { resolvedAt: new Date(), resolvedById: r.l.who.actor.id } : { resolvedAt: null, resolvedById: null } });
    return NextResponse.json({ ok: true });
  }
  if (typeof b.body === "string") {
    if (r.c.authorId !== r.l.who.actor.id) return NextResponse.json({ error: "Only its author can edit a comment." }, { status: 403 });
    const body = b.body.trim();
    if (!body || body.length > 4000) return NextResponse.json({ error: "Write the comment (up to 4000 characters)." }, { status: 400 });
    await prisma.caseReportComment.update({ where: { id: r.c.id }, data: { body, editedAt: new Date() } });
    return NextResponse.json({ ok: true });
  }
  return NextResponse.json({ error: "Nothing to change." }, { status: 400 });
}

export async function DELETE(req: NextRequest, props: Params) {
  const r = await load(req, props);
  if (r instanceof NextResponse) return r;
  if (r.c.authorId !== r.l.who.actor.id) return NextResponse.json({ error: "Only its author can delete a comment." }, { status: 403 });
  await prisma.caseReportComment.deleteMany({ where: { OR: [{ id: r.c.id }, { parentId: r.c.id }] } });
  return NextResponse.json({ ok: true });
}
