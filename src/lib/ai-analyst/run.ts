/**
 * Answering one AI Analyst question: plan → retrieve → (source analysts) → synthesis. Progress is
 * written to the answer's row as it goes (status and trace), so the page can show what the agents
 * are doing while it polls. Runs on the forensicator-ai-analyst queue (see jobs/ai-analyst-worker).
 */
import { prisma } from "@/lib/db/prisma";
import { getAiConfig } from "@/lib/settings/system";
import { AiProviderError } from "@/lib/ai/provider";
import { CLOSED_STATUS } from "@/lib/cases/case-lock";
import { CaseContext, RefBook, caseManifest, manifestText, retrieve, SOURCE_IDS, type SourceId } from "./sources";
import { analystPrompt, checkCitations, completePlan, contextTokensFor, describeFilters, parsePlan, planPrompt, synthesisPrompt, type Plan, type Turn } from "./agents";
import { openCaseAi, maskedText } from "@/lib/ai/case-ai";

export const PROVIDER_NAME: Record<string, string> = { ollama: "Ollama", openai: "OpenAI", openai_compatible: "an OpenAI-compatible service", azure_openai: "Azure OpenAI", anthropic: "Anthropic" };

/** Evidence up to this size goes straight to synthesis; more is read by source analysts first.
 *  Near the most that fits a 32k context: a local model reads far faster than it writes, so one
 *  long prompt beats several agents each writing notes. Also the most one analyst is given. */
const SINGLE_PASS_CHARS = 45_000;
/** For one model call. */
const TIMEOUT_MS = 15 * 60_000;
/** Statuses of an answer still being worked on. The others: complete, failed, cancelled. */
export const RUNNING = ["queued", "planning", "retrieving", "analyzing", "writing"];

/** The answer was cancelled, or its conversation deleted, while it was worked on. */
class Stopped extends Error {}

export const INTERRUPTED = "The answer was interrupted (the server restarted or the AI service stopped responding). Ask again.";

export type TraceStep = {
  step: number; source: SourceId | "plan" | "synthesis"; label: string; detail: string;
  status: "running" | "done" | "failed"; rows?: number; total?: number | null; seconds?: number; note?: string;
};

export async function runAnswer(answerId: string): Promise<void> {
  const answer = await prisma.aiMessage.findUnique({ where: { id: answerId }, include: { conversation: true } });
  if (!answer || answer.role !== "assistant" || !RUNNING.includes(answer.status)) return;
  if (answer.status !== "queued") {
    // Picked up again after the process that was answering it died. Not restarted: if the answer
    // itself exhausted the server, it would do so again.
    await prisma.aiMessage.update({ where: { id: answerId }, data: { status: "failed", error: INTERRUPTED, completedAt: new Date() } });
    return;
  }
  const conv = answer.conversation;
  const trace: TraceStep[] = [];
  // Someone may stop the answer, or delete the conversation, at any moment, from any process: the
  // row says so. It is watched while the model works, and never written over once stopped.
  const stop = new AbortController();
  const save = async (data: Record<string, unknown>) => {
    const r = await prisma.aiMessage.updateMany({ where: { id: answerId, status: { in: RUNNING } }, data: { ...data, trace: trace as never } });
    if (!r.count) { stop.abort(); throw new Stopped(); }
  };
  const watch = setInterval(() => {
    prisma.aiMessage.findUnique({ where: { id: answerId }, select: { status: true } })
      .then((m) => { if (!m || m.status === "cancelled") stop.abort(); }).catch(() => {});
  }, 1500);

  // What the model was shown, once it has been: logged however the answer ends.
  let shown: Record<string, unknown> | null = null;
  let masked = (): Record<string, unknown> => ({});
  const audit = async (outcome: "complete" | "failed" | "cancelled", more: Record<string, unknown> = {}) => {
    if (!shown) return;
    await prisma.auditLog.create({
      data: {
        actorId: answer.createdById, actorEmail: conv.createdByEmail, action: "ai_analyst_answer", resourceType: "case", resourceId: conv.caseId,
        organizationId: conv.organizationId,
        metadata: { conversationId: conv.id, messageId: answerId, outcome, ...shown, ...masked(), ...more, seconds: secs(answer.createdAt.getTime()) } as never,
      },
    }).catch((e) => console.error("[ai-analyst] audit log:", e));
  };

  try {
    const kase = await prisma.case.findUnique({ where: { id: conv.caseId }, select: { status: true } });
    if (!kase) throw new Error("The case no longer exists.");
    if (kase.status === CLOSED_STATUS) throw new Error("The case was closed before the question was answered.");
    const { enabled, ...ai } = await getAiConfig();
    if (!enabled) throw new Error("AI is not set up: an administrator can set it up in Settings → AI Analysis.");
    // Checked again here: the policy, or the AI service, may have changed since the question was asked.
    const caseAi = await openCaseAi(ai, { use: "analyst", organizationId: conv.organizationId, caseIds: [conv.caseId] });
    if (!caseAi.policy.allowed) throw new Error(caseAi.policy.reason ?? "Your organization's AI policy does not allow this.");
    masked = () => { const m = caseAi.masked(); return m ? { masked: m } : {}; };
    const mayRead = (s: string) => !caseAi.policy.sources || (caseAi.policy.sources as string[]).includes(s);
    const refused = (answer.sources as string[]).filter((s) => !mayRead(s));
    if (refused.length) throw new Error(`Your organization's AI policy no longer allows sending these sources to the AI service: ${refused.join(", ")}. Ask again without them.`);

    // The question is the user message just before this answer; earlier pairs are the history.
    const thread = await prisma.aiMessage.findMany({ where: { conversationId: conv.id, createdAt: { lte: answer.createdAt } }, orderBy: { createdAt: "asc" } });
    let qIndex = -1;
    for (let i = thread.length - 1; i >= 0 && qIndex < 0; i--) if (thread[i].role === "user") qIndex = i;
    const question = thread[qIndex]?.content ?? "";
    const turns: Turn[] = [];
    for (let i = 0; i < qIndex; i++) {
      const next = thread[i + 1];
      if (thread[i].role === "user" && next?.role === "assistant" && next.status === "complete"
        // An earlier answer tells what its sources said: those the policy keeps from this service stay out.
        && (next.sources as string[]).every(mayRead)) turns.push({ question: thread[i].content, answer: next.content });
    }
    const recent = turns.slice(-3);

    await save({ status: "planning", startedAt: new Date(), provider: ai.provider, model: ai.model });
    const ctx = new CaseContext(conv.caseId);
    const manifest = await caseManifest(ctx);
    const selected = (answer.sources as string[]).filter((s): s is SourceId => (SOURCE_IDS as string[]).includes(s));
    const available = selected.filter((s) => manifest.sources.find((m) => m.id === s)?.available);
    if (!available.length) throw new Error("None of the selected sources has data in this case.");

    const call = async (prompt: string, opts: { json?: boolean; maxTokens: number; onText?: (text: string) => void }) => {
      if (stop.signal.aborted) throw new Stopped();
      return caseAi.complete(prompt, { timeoutMs: TIMEOUT_MS, think: false, contextTokens: contextTokensFor(prompt, opts.maxTokens), json: opts.json, maxTokens: opts.maxTokens, stream: true, onText: opts.onText, signal: stop.signal })
        .catch((e) => { throw stop.signal.aborted ? new Stopped() : e; });
    };

    // 1. Plan.
    let t0 = Date.now();
    trace.push({ step: 0, source: "plan", label: "Planner", detail: "Choosing what to read", status: "running" });
    await save({});
    let plan: Plan;
    try {
      const reply = await call(planPrompt({ question, manifest: manifestText(manifest, available), selected: available, turns: recent }), { json: true, maxTokens: 800 });
      plan = completePlan(parsePlan(reply, available), available);
    } catch (e) {
      if (!(e instanceof AiProviderError)) throw e;
      throw new Error(`The AI service did not answer: ${e.message}`);
    }
    trace[0] = { ...trace[0], status: "done", seconds: secs(t0), detail: plan.fallback ? "The planner's reply was not usable: reading each selected source" : plan.approach || `${plan.steps.length} steps`, note: plan.fallback ? "fallback" : undefined };

    // 2. Retrieve.
    await save({ status: "retrieving", plan: plan as never });
    const book = new RefBook();
    const coverage: string[] = [];
    const given = new Set<string>(); // rows already read by an earlier step are not repeated
    const results: { label: string; why: string; lines: string[]; total: number | null; read: string }[] = [];
    for (const [i, step] of plan.steps.entries()) {
      t0 = Date.now();
      const n = trace.push({ step: i + 1, source: step.source, label: step.source, detail: `${describeFilters(step.filters)}${step.why ? ` · ${step.why}` : ""}`, status: "running" }) - 1;
      await save({});
      try {
        const r = await retrieve(ctx, step.source, step.filters, book);
        trace[n] = { ...trace[n], label: r.label, status: "done", rows: r.rows, total: r.total, seconds: secs(t0), note: r.note };
        coverage.push(`- ${r.label}, ${describeFilters(step.filters)}: ${rowsRead(r)}${r.note ? ` (${r.note})` : ""}`);
        const fresh = r.lines.filter((l) => { const id = l.slice(0, l.indexOf("]")); if (given.has(id)) return false; given.add(id); return true; });
        if (fresh.length) results.push({ label: r.label, why: step.why, lines: fitting([...(r.overview ?? []), ...fresh]), total: r.total, read: rowsRead(r) });
      } catch (e) {
        trace[n] = { ...trace[n], status: "failed", seconds: secs(t0), note: (e as Error).message.slice(0, 300) };
        coverage.push(`- ${step.source}, ${describeFilters(step.filters)}: the search FAILED, nothing was read`);
      }
    }
    for (const s of SOURCE_IDS) if (!selected.includes(s) && manifest.sources.find((m) => m.id === s)?.available) coverage.push(`- ${s}: NOT searched (the case has this data, but the analyst did not select it)`);
    await save({});
    if (!results.length) throw new Error("The planned searches found no matching rows. Try broader wording or more sources.");

    shown = {
      provider: ai.provider, model: ai.model, sources: available,
      steps: plan.steps.map((s) => ({ source: s.source, filters: s.filters })),
      // Every record id given to the model, by kind (chain of custody of the AI's input).
      recordsSent: [...book.refs.values()].reduce<Record<string, string[]>>((a, c) => ((a[c.kind] ??= []).push(c.id), a), {}),
    };

    // 3. Source analysts, when the rows don't fit one prompt.
    const evidenceText = results.map((r) => `### ${r.label} (${r.read})\n${r.lines.join("\n")}`).join("\n\n");
    let evidence = evidenceText;
    let fromNotes = false;
    if (evidenceText.length > SINGLE_PASS_CHARS) {
      await save({ status: "analyzing" });
      const notes: string[] = [];
      for (const r of results) {
        t0 = Date.now();
        const n = trace.push({ step: trace.length, source: "synthesis", label: `Analyst: ${r.label}`, detail: `Reading ${r.lines.length} rows`, status: "running" }) - 1;
        await save({});
        try {
          const reply = await call(analystPrompt({ question, label: r.label, why: r.why, lines: r.lines, total: r.total }), { maxTokens: 700 });
          notes.push(`### ${r.label}\n${reply.trim()}`);
          trace[n] = { ...trace[n], status: "done", seconds: secs(t0) };
        } catch (e) {
          if (e instanceof Stopped) throw e;
          trace[n] = { ...trace[n], status: "failed", seconds: secs(t0), note: (e as Error).message.slice(0, 300) };
        }
      }
      if (!notes.length) throw new Error("No source analyst could read its rows: the AI service did not answer.");
      evidence = notes.join("\n\n");
      fromNotes = true;
    }

    // 4. Synthesis.
    await save({ status: "writing" });
    t0 = Date.now();
    const n = trace.push({ step: trace.length, source: "synthesis", label: "Lead analyst", detail: "Writing the answer", status: "running" }) - 1;
    await save({});
    let reply: string;
    // The answer is shown as it is written, its citations checked as they come.
    const known = new Set(book.refs.keys());
    const cite = (ids: string[]) => Object.fromEntries(ids.map((id) => [id, book.refs.get(id)!])) as never;
    let savedAt = 0, saving = false;
    const onText = (text: string) => {
      if (saving || Date.now() - savedAt < 1000) return;
      const part = checkCitations(unfinished(text), known);
      if (!part.text) return;
      saving = true; savedAt = Date.now();
      save({ content: part.text, citations: cite(part.used) }).catch(() => {}).finally(() => { saving = false; });
    };
    try {
      reply = await call(synthesisPrompt({ question, turns: recent, approach: plan.approach, coverage: coverage.join("\n"), evidence, fromNotes }), { maxTokens: 3000, onText });
    } catch (e) {
      if (e instanceof Stopped) throw e;
      throw new Error(`The AI service did not answer: ${(e as Error).message}`);
    }
    const checked = checkCitations(unfence(reply), known);
    if (!checked.text) throw new Error("The AI service answered with nothing usable. Try again or rephrase the question.");
    trace[n] = { ...trace[n], status: "done", seconds: secs(t0), detail: `${checked.used.length} records cited${checked.dropped ? `, ${checked.dropped} made-up citations removed` : ""}`, note: maskedText(caseAi.masked()) ?? undefined };
    await save({ status: "complete", content: checked.text, citations: cite(checked.used), completedAt: new Date() });

    await audit("complete", { cited: checked.used.length });
  } catch (e) {
    if (e instanceof Stopped) {
      await audit("cancelled");
      console.log(`[ai-analyst] answer ${answerId} stopped`);
      return;
    }
    const message = e instanceof Error ? e.message : "Unknown error";
    for (const t of trace) if (t.status === "running") t.status = "failed";
    await save({ status: "failed", error: message.slice(0, 2000), completedAt: new Date() }).catch(() => {});
    await audit("failed", { error: message.slice(0, 500) });
    console.error(`[ai-analyst] answer ${answerId} failed:`, message);
  } finally {
    clearInterval(watch);
  }
}

const unfence = (text: string) => text.replace(/^\s*```(?:markdown)?\n?|```\s*$/g, "");

/** A reply still being written, without the citation or emphasis it stops in the middle of. */
function unfinished(text: string): string {
  const t = unfence(text).replace(/\[[^\]\n]{0,80}$/, "");
  return (t.slice(t.lastIndexOf("\n") + 1).match(/\*\*/g)?.length ?? 0) % 2 ? t.replace(/\*\*(?=[^*]*$)/, "") : t;
}

/** What a search read, in words the model can't take for an incomplete search when it wasn't. */
function rowsRead(r: { rows: number; total: number | null; covered?: number }): string {
  if (r.total === null) return `${r.rows} rows read`;
  if (r.total === 0) return "nothing matched";
  if (r.rows >= r.total) return `all ${r.total} matching rows read`;
  if ((r.covered ?? r.rows) >= r.total) return `all ${r.total} matching rows read, similar ones folded into ${r.rows}`;
  return `${r.rows} rows read of ${r.total} matching`;
}

/** The lines that fit one prompt. */
function fitting(lines: string[]): string[] {
  let used = 0;
  return lines.filter((l) => (used += l.length + 1) <= SINGLE_PASS_CHARS);
}

function secs(since: number): number {
  return Math.round((Date.now() - since) / 100) / 10;
}
