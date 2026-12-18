/** POST /api/ai-analyst/conversations/[id]/messages { question, sources } — a follow-up question;
 *  the agents see the conversation's earlier answers. */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { analystConversation } from "@/lib/ai-analyst/access";
import { ask, checkAsk } from "@/lib/ai-analyst/ask";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ id: string }> };

export async function POST(req: NextRequest, props: Params) {
  const { id } = await props.params;
  const l = await analystConversation(req, id, { ask: true });
  if (l instanceof NextResponse) return l;
  const busy = await prisma.aiMessage.count({ where: { conversationId: id, status: { in: ["queued", "planning", "retrieving", "analyzing", "writing"] } } });
  if (busy) return NextResponse.json({ error: "Wait for the current answer before asking the next question." }, { status: 409 });
  const q = await checkAsk(l.who.actor, l.conv.organizationId, await req.json().catch(() => null));
  if (q instanceof NextResponse) return q;
  const answerId = await ask(id, l.who.actor.id, q);
  return NextResponse.json({ answerId }, { status: 201 });
}
