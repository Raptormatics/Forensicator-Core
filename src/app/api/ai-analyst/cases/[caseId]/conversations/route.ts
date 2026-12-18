/** GET  /api/ai-analyst/cases/[caseId]/conversations — the latest conversations (the case page).
 *  POST /api/ai-analyst/cases/[caseId]/conversations { question, sources } — starts a conversation
 *  with its first question; the answer is worked out in the background. */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { analystCase } from "@/lib/ai-analyst/access";
import { ask, checkAsk } from "@/lib/ai-analyst/ask";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ caseId: string }> };

export async function GET(req: NextRequest, props: Params) {
  const { caseId } = await props.params;
  const l = await analystCase(req, caseId);
  if (l instanceof NextResponse) return l;
  const rows = await prisma.aiConversation.findMany({
    where: { caseId }, orderBy: { updatedAt: "desc" }, take: 5,
    select: { id: true, title: true, updatedAt: true, _count: { select: { messages: { where: { role: "user" } } } } },
  });
  return NextResponse.json({ conversations: rows.map((c) => ({ id: c.id, title: c.title, updatedAt: c.updatedAt, questions: c._count.messages })) });
}

export async function POST(req: NextRequest, props: Params) {
  const { caseId } = await props.params;
  const l = await analystCase(req, caseId, { ask: true });
  if (l instanceof NextResponse) return l;
  const q = await checkAsk(l.who.actor, l.kase.organizationId, await req.json().catch(() => null));
  if (q instanceof NextResponse) return q;

  const title = q.question.replace(/\s+/g, " ").slice(0, 90) + (q.question.length > 90 ? "…" : "");
  const conv = await prisma.aiConversation.create({
    data: { caseId, organizationId: l.kase.organizationId, title, createdById: l.who.actor.id, createdByEmail: l.who.actor.email },
  });
  const answerId = await ask(conv.id, l.who.actor.id, q);
  return NextResponse.json({ conversationId: conv.id, answerId }, { status: 201 });
}
