/** POST /api/ai-analyst/messages/[id]/save
 *    { as: "note" }                — the answer (with its question and citations) as a case note
 *    { as: "tasks", tasks: [...] } — chosen next steps as case tasks */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { analystConversation } from "@/lib/ai-analyst/access";
import type { Citation } from "@/lib/ai-analyst/sources";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ id: string }> };

export async function POST(req: NextRequest, props: Params) {
  const { id } = await props.params;
  const answer = await prisma.aiMessage.findUnique({ where: { id } }).catch(() => null);
  if (!answer || answer.role !== "assistant") return NextResponse.json({ error: "Answer not found" }, { status: 404 });
  if (answer.status !== "complete") return NextResponse.json({ error: "Only a finished answer can be saved." }, { status: 409 });
  const l = await analystConversation(req, answer.conversationId, { ask: true });
  if (l instanceof NextResponse) return l;
  const body = await req.json().catch(() => ({}));
  const question = await prisma.aiMessage.findFirst({ where: { conversationId: answer.conversationId, role: "user", createdAt: { lt: answer.createdAt } }, orderBy: { createdAt: "desc" } });
  const caseId = l.conv.caseId;
  const audit = (what: string, metadata: Record<string, unknown>) => prisma.auditLog.create({
    data: {
      actorId: l.who.actor.id, actorEmail: l.who.actor.email, actorIp: l.who.custody.ip, action: what, resourceType: "case", resourceId: caseId,
      organizationId: l.conv.organizationId, metadata: { conversationId: l.conv.id, messageId: id, ...metadata } as never,
    },
  });

  if (body.as === "note") {
    const cites = Object.entries((answer.citations ?? {}) as Record<string, Citation>);
    const content = [
      `AI Analyst answer (${answer.model ?? "AI"}, ${(answer.completedAt ?? answer.createdAt).toISOString().slice(0, 16).replace("T", " ")} UTC). AI output: verify before relying on it.`,
      question ? `Question: ${question.content}` : "",
      "",
      answer.content,
      ...(cites.length ? ["", "Cited records:", ...cites.map(([ref, c]) => `[${ref}] ${c.label}${c.detail ? ` (${c.detail})` : ""}`)] : []),
    ].filter((x, i) => x !== "" || i > 1).join("\n");
    const note = await prisma.caseNote.create({ data: { caseId, authorId: l.who.actor.id, content } });
    await audit("ai_analyst_save_note", { noteId: note.id });
    return NextResponse.json({ ok: true, noteId: note.id }, { status: 201 });
  }

  if (body.as === "tasks") {
    const tasks = (Array.isArray(body.tasks) ? body.tasks : []).filter((t: unknown): t is string => typeof t === "string" && !!t.trim()).map((t: string) => t.trim().slice(0, 300)).slice(0, 20);
    if (!tasks.length) return NextResponse.json({ error: "Choose at least one next step." }, { status: 400 });
    const notes = `Suggested by the AI Analyst${question ? ` in answer to: "${question.content.slice(0, 500)}"` : ""}. Conversation: ${l.conv.title}`;
    await prisma.caseTask.createMany({ data: tasks.map((title: string) => ({ caseId, title: title.replace(/\[[A-Z]\d{1,4}(?:,\s*[A-Z]\d{1,4})*\]/g, "").trim(), notes, createdById: l.who.actor.id })) });
    await audit("ai_analyst_save_tasks", { tasks: tasks.length });
    return NextResponse.json({ ok: true, created: tasks.length }, { status: 201 });
  }

  return NextResponse.json({ error: "Save as \"note\" or \"tasks\"." }, { status: 400 });
}
