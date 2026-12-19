/** GET    /api/ai-analyst/conversations/[id] — the conversation's questions and answers (polled
 *          while an answer is being worked out).
 *  DELETE /api/ai-analyst/conversations/[id] — deletes it (the audit log keeps what was asked). */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { analystConversation, caseRef, STALE_MS } from "@/lib/ai-analyst/access";
import { INTERRUPTED, RUNNING } from "@/lib/ai-analyst/run";
import { ensureAnalystWorker } from "@/lib/jobs/ai-analyst-worker";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ id: string }> };

export async function GET(req: NextRequest, props: Params) {
  const { id } = await props.params;
  const l = await analystConversation(req, id);
  if (l instanceof NextResponse) return l;
  ensureAnalystWorker();
  let messages = await prisma.aiMessage.findMany({ where: { conversationId: id }, orderBy: { createdAt: "asc" } });
  const lost = messages.filter((m) => RUNNING.includes(m.status) && Date.now() - (m.startedAt ?? m.createdAt).getTime() > STALE_MS);
  if (lost.length) {
    await prisma.aiMessage.updateMany({ where: { id: { in: lost.map((m) => m.id) } }, data: { status: "failed", error: INTERRUPTED } });
    messages = await prisma.aiMessage.findMany({ where: { conversationId: id }, orderBy: { createdAt: "asc" } });
  }
  return NextResponse.json({
    conversation: { id: l.conv.id, title: l.conv.title, caseId: l.conv.caseId, createdBy: l.conv.createdByEmail, createdAt: l.conv.createdAt,
      compared: l.compared.map((c) => ({ id: c.id, ref: caseRef(c), title: c.title })) },
    messages: messages.map((m) => ({
      id: m.id, role: m.role, content: m.content, sources: m.sources, status: m.status, plan: m.plan, trace: m.trace, citations: m.citations,
      changes: m.changes ? { since: (m.changes as { since?: string }).since ?? null, lines: (m.changes as { lines?: string[] }).lines ?? [] } : null,
      error: m.error, provider: m.provider, model: m.model, startedAt: m.startedAt, completedAt: m.completedAt, createdAt: m.createdAt,
    })),
    running: messages.some((m) => RUNNING.includes(m.status)),
  });
}

export async function DELETE(req: NextRequest, props: Params) {
  const { id } = await props.params;
  const l = await analystConversation(req, id, { ask: true });
  if (l instanceof NextResponse) return l;
  await prisma.aiConversation.delete({ where: { id } });
  await prisma.auditLog.create({
    data: {
      actorId: l.who.actor.id, actorEmail: l.who.actor.email, actorIp: l.who.custody.ip, action: "ai_analyst_conversation_delete",
      resourceType: "case", resourceId: l.conv.caseId, organizationId: l.conv.organizationId,
      metadata: { conversationId: id, title: l.conv.title } as never,
    },
  });
  return NextResponse.json({ ok: true });
}
