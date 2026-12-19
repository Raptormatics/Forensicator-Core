/** Asking a question: checks (AI settings, Enterprise policy) and queuing the answer. */
import { NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { readQuestion } from "./access";
import { SOURCE_IDS } from "./sources";
import type { Changes } from "./agents";
import { getAiConfig } from "@/lib/settings/system";
import { aiPolicy } from "@/lib/ai/policy";
import type { AuthActor } from "@/lib/auth/api-guard";
import { isExternalAi } from "@/lib/ai/provider";
import { enqueueAnswer } from "@/lib/jobs/ai-analyst-worker";

/** The question, checked against the AI settings and (Enterprise) the organization's AI policy. */
export async function checkAsk(actor: AuthActor, organizationId: string | null, body: unknown) {
  const ai = await getAiConfig();
  if (!ai.enabled) return NextResponse.json({ error: "AI is not set up: an administrator can set it up in Settings → AI Analysis." }, { status: 409 });
  const q = readQuestion(body, SOURCE_IDS);
  if (q instanceof NextResponse) return q;
  const policy = await aiPolicy({ use: "analyst", organizationId, external: isExternalAi(ai), actor });
  if (!policy.allowed) return NextResponse.json({ error: policy.reason ?? "Your organization's AI policy does not allow you to ask questions." }, { status: 403 });
  if (policy.sources) {
    const refused = q.sources.filter((s) => !policy.sources!.includes(s as never));
    if (refused.length) return NextResponse.json({ error: `Your organization's AI policy does not allow sending these sources to the AI service: ${refused.join(", ")}.` }, { status: 403 });
  }
  return q;
}

/** Records the question and a queued answer, and queues the answer. changes: asked on a schedule
 *  (Enterprise), so it waits for the questions people ask. */
export async function ask(conversationId: string, actorId: string, q: { question: string; sources: string[] }, changes?: Changes): Promise<string> {
  const scheduled = changes ? { changes: changes as never } : {};
  await prisma.aiMessage.create({ data: { conversationId, role: "user", content: q.question, sources: q.sources, createdById: actorId, ...scheduled } });
  // Created a moment later, so it sorts after its question.
  const answer = await prisma.aiMessage.create({ data: { conversationId, role: "assistant", content: "", sources: q.sources, status: "queued", createdById: actorId, createdAt: new Date(Date.now() + 1), ...scheduled } });
  await prisma.aiConversation.update({ where: { id: conversationId }, data: { updatedAt: new Date() } });
  try { await enqueueAnswer(answer.id, { background: !!changes }); }
  catch (e) {
    // The queue is unreachable: fail the answer, or it would block the conversation.
    console.error("[ai-analyst] could not queue the answer:", e);
    await prisma.aiMessage.update({ where: { id: answer.id }, data: { status: "failed", error: "The question could not be queued: the job queue (Redis) is not reachable.", completedAt: new Date() } });
  }
  return answer.id;
}
