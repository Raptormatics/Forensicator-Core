/** POST /api/ai-analyst/messages/[id]/cancel — stops an answer being worked out, or waiting its
 *  turn. Anyone who may ask about the case can: one answer is worked out at a time, so a question
 *  that takes long holds up everyone's. */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { analystConversation } from "@/lib/ai-analyst/access";
import { RUNNING, type TraceStep } from "@/lib/ai-analyst/run";
import { dequeueAnswer } from "@/lib/jobs/ai-analyst-worker";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ id: string }> };

export async function POST(req: NextRequest, props: Params) {
  const { id } = await props.params;
  const answer = await prisma.aiMessage.findUnique({ where: { id } }).catch(() => null);
  if (!answer || answer.role !== "assistant") return NextResponse.json({ error: "Answer not found" }, { status: 404 });
  const l = await analystConversation(req, answer.conversationId, { stop: true });
  if (l instanceof NextResponse) return l.status === 404 ? NextResponse.json({ error: "Answer not found" }, { status: 404 }) : l;

  const trace = ((answer.trace ?? []) as unknown as TraceStep[]).map((t) => (t.status === "running" ? { ...t, status: "failed" as const, note: "stopped" } : t));
  const stopped = await prisma.aiMessage.updateMany({
    where: { id, status: { in: RUNNING } },
    data: { status: "cancelled", error: `Stopped by ${l.who.actor.email}.`, completedAt: new Date(), trace: trace as never },
  });
  if (!stopped.count) return NextResponse.json({ error: "This answer has already finished." }, { status: 409 });
  await dequeueAnswer(id).catch((e) => console.error("[ai-analyst] could not take the answer off the queue:", e));
  await prisma.auditLog.create({
    data: {
      actorId: l.who.actor.id, actorEmail: l.who.actor.email, actorIp: l.who.custody.ip, action: "ai_analyst_cancel", resourceType: "case", resourceId: l.conv.caseId,
      organizationId: l.conv.organizationId, metadata: { conversationId: l.conv.id, messageId: id, while: answer.status } as never,
    },
  });
  return NextResponse.json({ ok: true });
}
