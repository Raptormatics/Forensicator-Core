/** GET  /api/reports/studio/[reportId]/ai-draft — whether AI drafting is available, and with what.
 *  POST { section, instruction?, content? } — a draft of one section from the case's data, in
 *  the report's language, for the analyst to preview and insert. Nothing is changed here. */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { getAiConfig } from "@/lib/settings/system";
import { isExternalAi, AiProviderError } from "@/lib/ai/provider";
import { openCaseAi } from "@/lib/ai/case-ai";
import { aiPolicy } from "@/lib/ai/policy";
import { loadReport, currentContent } from "@/lib/report-studio/access";
import { loadCaseData } from "@/lib/report-studio/case-data";
import { caseFacts, draftPrompt, parseDraft } from "@/lib/report-studio/ai-draft";
import { langOf } from "@/lib/report-studio/i18n";
import type { JNode } from "@/lib/report-studio/doc";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
export const maxDuration = 300;

type Params = { params: Promise<{ reportId: string }> };

const PROVIDER_NAME: Record<string, string> = { ollama: "Ollama", openai: "OpenAI", openai_compatible: "an OpenAI-compatible service", azure_openai: "Azure OpenAI", anthropic: "Anthropic" };

export async function GET(req: NextRequest, props: Params) {
  const { reportId } = await props.params;
  const l = await loadReport(req, reportId);
  if (l instanceof NextResponse) return l;
  const ai = await getAiConfig();
  const policy = await aiPolicy({ use: "report_draft", organizationId: l.kase.organizationId, external: isExternalAi(ai), actor: l.who.actor });
  return NextResponse.json({
    policy: { allowed: policy.allowed, reason: policy.reason ?? null, masks: policy.masks },
    enabled: ai.enabled, provider: PROVIDER_NAME[ai.provider] ?? ai.provider, model: ai.model,
    // Where case data goes: a local Ollama stays in your network; the others are cloud services.
    external: isExternalAi(ai),
    host: ai.provider === "ollama" || ai.provider === "openai_compatible" ? ai.host : null,
  });
}

export async function POST(req: NextRequest, props: Params) {
  const { reportId } = await props.params;
  const l = await loadReport(req, reportId, { write: true });
  if (l instanceof NextResponse) return l;
  const ai = await getAiConfig();
  if (!ai.enabled) return NextResponse.json({ error: "AI is not set up: an administrator can set it up in Settings → AI Analysis." }, { status: 409 });
  const caseAi = await openCaseAi(ai, { use: "report_draft", organizationId: l.kase.organizationId, caseIds: [l.kase.id], actor: l.who.actor });
  if (!caseAi.policy.allowed) return NextResponse.json({ error: caseAi.policy.reason }, { status: 403 });
  const body = await req.json().catch(() => ({}));
  const section = typeof body.section === "string" ? body.section.trim().slice(0, 200) : "";
  if (!section) return NextResponse.json({ error: "Put the cursor in the section to draft (under its heading)." }, { status: 400 });
  const instruction = typeof body.instruction === "string" && body.instruction.trim() ? body.instruction.trim().slice(0, 1000) : null;
  const content = (body.content && typeof body.content === "object" ? body.content : (await currentContent(l.report)).content) as JNode;
  const lang = langOf(l.report.language);

  const data = await loadCaseData(l.kase.id);
  const { text: facts, refs } = caseFacts(data);
  const prompt = draftPrompt({ facts, report: content ?? { type: "doc", content: [] }, reportTitle: l.report.title, section, instruction, lang });
  const started = Date.now();
  let reply: string;
  try {
    // Room for the prompt (about 3.5 characters a token) and a reply; Ollama only.
    const contextTokens = Math.min(32768, Math.max(8192, Math.ceil((prompt.length / 3.5 + 2500) / 1024) * 1024));
    reply = await caseAi.complete(prompt, { timeoutMs: 240_000, contextTokens, think: false });
  } catch (e) {
    const msg = e instanceof AiProviderError ? e.message : (e as Error).message;
    return NextResponse.json({ error: `The AI service did not answer: ${msg}` }, { status: 502 });
  }
  const draft = parseDraft(reply, refs);
  await prisma.auditLog.create({
    data: {
      actorId: l.who.actor.id, actorEmail: l.who.actor.email, actorIp: l.who.custody.ip, action: "report_ai_draft",
      resourceType: "case_report", resourceId: reportId, organizationId: l.kase.organizationId,
      metadata: { caseId: l.kase.id, section, provider: ai.provider, model: ai.model, promptChars: prompt.length, replyChars: reply.length, seconds: Math.round((Date.now() - started) / 1000), cited: draft.cited.length, ...(caseAi.masked() ? { masked: caseAi.masked() } : {}) } as never,
    },
  });
  if (!draft.nodes.length) return NextResponse.json({ error: "The AI service answered with nothing usable. Try again, or add an instruction." }, { status: 502 });
  return NextResponse.json({ nodes: draft.nodes, cited: draft.cited.length, toConfirm: draft.toConfirm, model: ai.model, seconds: Math.round((Date.now() - started) / 1000) });
}
