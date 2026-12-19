/** POST /api/ai-analyst/messages/[id]/save
 *    { as: "note" }                — the answer (with its question and citations) as a case note
 *    { as: "tasks", tasks: [...] } — chosen next steps as case tasks
 *    { as: "report", reportId, title?, working? } — a section at the end of a draft report, in a new
 *      revision marked AI-assisted; working: with its Gaps and Next steps */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { analystConversation, caseRef } from "@/lib/ai-analyst/access";
import type { Citation } from "@/lib/ai-analyst/sources";
import { answerSection } from "@/lib/ai-analyst/to-report";
import { currentContent, loadReport } from "@/lib/report-studio/access";
import type { JNode } from "@/lib/report-studio/doc";
import { Prisma } from "@prisma/client";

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
  const home = caseRef(l.kase);
  const compared = l.compared.map(caseRef);
  // Only records of other cases say which case they are from.
  const citations = Object.fromEntries(Object.entries((answer.citations ?? {}) as Record<string, Citation>)
    .map(([ref, c]) => [ref, c.caseRef === home ? { ...c, caseRef: undefined } : c])) as Record<string, Citation>;
  const audit = (what: string, metadata: Record<string, unknown>) => prisma.auditLog.create({
    data: {
      actorId: l.who.actor.id, actorEmail: l.who.actor.email, actorIp: l.who.custody.ip, action: what, resourceType: "case", resourceId: caseId,
      organizationId: l.conv.organizationId, metadata: { conversationId: l.conv.id, messageId: id, ...metadata } as never,
    },
  });

  if (body.as === "note") {
    const cites = Object.entries(citations);
    const content = [
      `AI Analyst answer (${answer.model ?? "AI"}, ${(answer.completedAt ?? answer.createdAt).toISOString().slice(0, 16).replace("T", " ")} UTC). AI output: verify before relying on it.`,
      question ? `Question: ${question.content}` : "",
      ...(compared.length ? [`Also read: ${compared.join(", ")}. This note holds information from those cases.`] : []),
      "",
      answer.content,
      ...(cites.length ? ["", "Cited records:", ...cites.map(([ref, c]) => `[${ref}] ${c.caseRef ? `${c.caseRef}: ` : ""}${c.label}${c.detail ? ` (${c.detail})` : ""}`)] : []),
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

  if (body.as === "report") {
    const r = await loadReport(req, typeof body.reportId === "string" ? body.reportId : "", { write: true });
    if (r instanceof NextResponse) return r;
    if (r.kase.id !== caseId) return NextResponse.json({ error: "Report not found" }, { status: 404 });
    const now = Date.now();
    // Edits are autosaved every few seconds: a fresh one by someone else means they are writing.
    if (r.report.workingById && r.report.workingById !== l.who.actor.id && r.report.workingAt && now - r.report.workingAt.getTime() < 2 * 60_000) {
      const by = await prisma.user.findUnique({ where: { id: r.report.workingById }, select: { name: true, email: true } });
      return NextResponse.json({ error: `${by?.name || by?.email || "Someone"} is editing this report. Try again in a few minutes.` }, { status: 409 });
    }
    const cur = await currentContent(r.report);
    const content = (cur.content ?? { type: "doc", content: [] }) as JNode;
    const title = (typeof body.title === "string" && body.title.trim() ? body.title : question?.content ?? "AI Analyst").replace(/\s+/g, " ").trim().slice(0, 160);
    const section = answerSection(title, answer.content, citations, { working: body.working === true });
    const base = r.report.latestRevision;
    const saved = await prisma.$transaction(async (tx) => {
      const u = await tx.caseReport.updateMany({
        // workingAt: nobody autosaved between reading the text and adding to it.
        where: { id: r.report.id, latestRevision: base, status: "draft", workingAt: r.report.workingAt },
        data: { latestRevision: { increment: 1 }, workingContent: Prisma.DbNull, workingBase: null, workingById: null, workingAt: null },
      });
      if (!u.count) return null;
      return tx.caseReportRevision.create({
        data: {
          reportId: r.report.id, number: base + 1, content: { ...content, content: [...(content.content ?? []), ...section.nodes] } as unknown as Prisma.InputJsonValue,
          comment: `Added an AI Analyst answer: ${title}${cur.fromWorking ? " (with the unsaved edits)" : ""}`.slice(0, 500), aiAssisted: true, createdById: l.who.actor.id,
        },
      });
    });
    if (!saved) return NextResponse.json({ error: "The report changed just now. Try again." }, { status: 409 });
    await audit("ai_analyst_save_report", { reportId: r.report.id, revision: saved.number, cited: section.cited });
    return NextResponse.json({ ok: true, reportId: r.report.id, revision: saved.number, cited: section.cited }, { status: 201 });
  }

  return NextResponse.json({ error: "Save as \"note\", \"tasks\" or \"report\"." }, { status: 400 });
}
