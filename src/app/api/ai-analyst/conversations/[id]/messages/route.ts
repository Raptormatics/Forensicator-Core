/** POST /api/ai-analyst/conversations/[id]/messages { question, sources } — a follow-up question;
 *  the agents see the conversation's earlier answers. */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { analystConversation } from "@/lib/ai-analyst/access";
import { RUNNING } from "@/lib/ai-analyst/run";
import { ask, checkAsk } from "@/lib/ai-analyst/ask";
import { casesToCompare } from "@/lib/ai-analyst/cross-case";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ id: string }> };

export async function POST(req: NextRequest, props: Params) {
  const { id } = await props.params;
  const l = await analystConversation(req, id, { ask: true });
  if (l instanceof NextResponse) return l;
  if (l.conv.comparedCaseIds.length) {
    const compared = await casesToCompare(l.who.actor, l.kase, l.conv.comparedCaseIds);
    if (compared instanceof NextResponse) return compared;
  }
  const busy = await prisma.aiMessage.count({ where: { conversationId: id, status: { in: RUNNING } } });
  if (busy) return NextResponse.json({ error: "Wait for the current answer before asking the next question." }, { status: 409 });
  const q = await checkAsk(l.who.actor, l.conv.organizationId, await req.json().catch(() => null));
  if (q instanceof NextResponse) return q;
  const answerId = await ask(id, l.who.actor.id, q);
  return NextResponse.json({ answerId }, { status: 201 });
}
