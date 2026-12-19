"use client";
/**
 * Intelligence → AI Analyst. Pick a case, choose which of its data the agents may read, ask (or
 * start from a suggested prompt and edit it). A planner decides what to read, source agents read
 * it, and the answer comes back with citations that open the records. Answers can be kept as case
 * notes, and their next steps turned into case tasks.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import {
  AlertTriangle, Bot, Check, CheckCircle2, ChevronDown, ChevronRight, CircleX, ClipboardList, Copy, Loader2, MessageSquarePlus,
  BookmarkPlus, CalendarClock, FileText, NotebookPen, Pencil, RotateCcw, Send, Sparkles, Square, Trash2, User,
} from "lucide-react";
import { AddToReport } from "./add-to-report";
import { useComparedCases, useSchedules, useSharedPrompts, type ComparedCase } from "@/components/enterprise-slots/ai-analyst";
import { AnswerMarkdown, kindLabel, nextSteps, type Citation } from "./answer-markdown";

type Info = {
  ai: { enabled: boolean; provider: string; model: string; external: boolean; host: string | null };
  policy: { allowed: boolean; reason: string | null; sources: string[] | null; masks: string[] };
  sources: { id: string; label: string; description: string }[];
  templates: Template[];
  crossCase: { max: number; templates: Template[] };
};
type Template = { id: string; group: string; title: string; prompt: string; sources: string[] };
type CaseRow = { id: string; caseSeq: number; title: string; status: string };
type SourceManifest = { id: string; label: string; available: boolean; count: number; summary: string };
type CaseInfo = {
  case: { id: string; ref: string; title: string; closed: boolean };
  manifest: { hosts: string[]; sources: SourceManifest[] };
  conversations: { id: string; caseId: string; cases: number; title: string; createdBy: string; updatedAt: string; questions: number }[];
};
type TraceStep = { step: number; source: string; label: string; detail: string; status: "running" | "done" | "failed"; rows?: number; total?: number | null; seconds?: number; note?: string };
type Message = {
  id: string; role: "user" | "assistant"; content: string; sources: string[]; status: string; trace: TraceStep[] | null;
  citations: Record<string, Citation> | null; changes: { since: string | null; lines: string[] } | null; error: string | null; model: string | null; startedAt: string | null; completedAt: string | null; createdAt: string;
};
type Thread = { conversation: { id: string; title: string; caseId: string; compared: ComparedCase[] }; messages: Message[]; running: boolean };

type SavedPrompt = { id: string; title: string; prompt: string; sources: string[] };

const NO_CASES: ComparedCase[] = [];
const NO_ROWS: CaseRow[] = [];

const STATUS_LABEL: Record<string, string> = {
  queued: "Waiting for the AI service", planning: "Planning what to read", retrieving: "Reading case data",
  analyzing: "Source analysts reading", writing: "Writing the answer",
};

async function json<T>(res: Response): Promise<T> {
  const b = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error((b as { error?: string }).error ?? `Request failed (${res.status})`);
  return b as T;
}

export function AiAnalyst() {
  const router = useRouter();
  const params = useSearchParams();
  const caseId = params.get("case") ?? "";
  const convId = params.get("c") ?? "";

  const [info, setInfo] = useState<Info | null>(null);
  const [cases, setCases] = useState<CaseRow[] | null>(null);
  const [caseInfo, setCaseInfo] = useState<CaseInfo | null>(null);
  const [thread, setThread] = useState<Thread | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [question, setQuestion] = useState("");
  const [showPrompts, setShowPrompts] = useState(false);
  const [mine, setMine] = useState<SavedPrompt[]>([]);
  /** The prompt being named and saved; id: one being changed. */
  const [naming, setNaming] = useState<{ id?: string; title: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const scroller = useRef<HTMLDivElement>(null);
  const box = useRef<HTMLTextAreaElement>(null);
  const bottom = useRef<HTMLDivElement>(null);

  const go = useCallback((c: string, conv?: string) => {
    const q = new URLSearchParams();
    if (c) q.set("case", c);
    if (conv) q.set("c", conv);
    router.replace(`/intelligence/ai-analyst${q.size ? `?${q}` : ""}`);
  }, [router]);

  useEffect(() => {
    fetch("/api/ai-analyst").then((r) => json<Info>(r)).then(setInfo).catch((e) => setError(e.message));
    fetch("/api/cases").then((r) => json<{ cases: CaseRow[] }>(r)).then((b) => setCases(b.cases)).catch(() => setCases([]));
    fetch("/api/ai-analyst/prompts").then((r) => json<{ prompts: SavedPrompt[] }>(r)).then((b) => setMine(b.prompts)).catch(() => {});
  }, []);

  const loadCase = useCallback(async () => {
    if (!caseId) { setCaseInfo(null); return; }
    try { setCaseInfo(await json<CaseInfo>(await fetch(`/api/ai-analyst/cases/${caseId}`))); }
    catch (e) { setError((e as Error).message); setCaseInfo(null); }
  }, [caseId]);
  useEffect(() => { setCaseInfo(null); loadCase(); }, [loadCase]);

  const opened = convId && thread?.conversation.id === convId ? thread.conversation.compared : convId ? NO_CASES : null;
  const others = useComparedCases({ caseId: caseInfo?.case.id ?? "", cases: cases ?? NO_ROWS, max: info?.crossCase.max ?? 0, fixed: opened, disabled: busy || !!caseInfo?.case.closed });
  /** What the case holds, and the other cases read with it. */
  const sources = useMemo(() => caseInfo?.manifest.sources.map((s) => others.holds.reduce((a, o) => {
    const x = o.sources.find((y) => y.id === s.id);
    return x?.available ? { ...a, available: true, count: a.count + x.count, summary: `${a.summary}\n${o.ref}: ${x.summary}` } : a;
  }, s)) ?? [], [caseInfo, others.holds]);

  // All the data the case has, until the analyst narrows it: what isn't selected can't be found.
  useEffect(() => {
    if (!caseInfo || !info) return;
    setSelected(new Set(caseInfo.manifest.sources.filter((s) => s.available && allowedSource(s.id)).map((s) => s.id)));
  }, [caseInfo?.case.id, !!info]); // eslint-disable-line react-hooks/exhaustive-deps

  // Data only the other cases have is read too.
  useEffect(() => {
    if (!caseInfo || !others.holds.length) return;
    const more = sources.filter((s) => s.available && allowedSource(s.id) && !caseInfo.manifest.sources.find((x) => x.id === s.id)?.available).map((s) => s.id);
    if (more.length) setSelected((p) => new Set([...p, ...more]));
  }, [others.holds]); // eslint-disable-line react-hooks/exhaustive-deps

  const loadThread = useCallback(async () => {
    if (!convId) { setThread(null); return; }
    try { setThread(await json<Thread>(await fetch(`/api/ai-analyst/conversations/${convId}`))); }
    catch (e) { setError((e as Error).message); setThread(null); }
  }, [convId]);
  useEffect(() => { loadThread(); }, [loadThread]);

  // Poll while an answer is being worked out.
  useEffect(() => {
    if (!thread?.running) return;
    const t = setTimeout(loadThread, thread.messages.some((m) => m.status === "writing") ? 1200 : 2500);
    return () => clearTimeout(t);
  }, [thread, loadThread]);
  const wasRunning = useRef(false);
  useEffect(() => {
    if (wasRunning.current && thread && !thread.running) loadCase();
    wasRunning.current = !!thread?.running;
  }, [thread, loadCase]);
  useEffect(() => { bottom.current?.scrollIntoView({ behavior: "smooth", block: "end" }); }, [thread?.messages.length]);
  // Follow an answer as it grows, unless the analyst has scrolled up to read.
  const writing = thread?.messages.find((m) => m.status === "writing")?.content.length ?? 0;
  useEffect(() => {
    const el = scroller.current;
    if (writing && el && el.scrollHeight - el.scrollTop - el.clientHeight < 240) el.scrollTop = el.scrollHeight;
  }, [writing]);

  const available = useMemo(() => new Set(sources.filter((s) => s.available).map((s) => s.id)), [sources]);
  const allowedSource = (id: string) => !info?.policy.sources || info.policy.sources.includes(id);
  const canAsk = !!info?.ai.enabled && !!info?.policy.allowed && !!caseInfo && !caseInfo.case.closed && !thread?.running && !busy;

  function applyTemplate(t: { prompt: string; sources: string[] }) {
    setQuestion(t.prompt);
    const s = t.sources.filter((x) => available.has(x) && allowedSource(x));
    if (s.length) setSelected(new Set(s));
    setShowPrompts(false);
    // Select the first <placeholder> for the analyst to type over.
    requestAnimationFrame(() => {
      const el = box.current;
      if (!el) return;
      el.focus();
      const a = t.prompt.indexOf("<"), b = t.prompt.indexOf(">", a);
      if (a >= 0 && b > a) el.setSelectionRange(a, b + 1);
    });
  }

  const shared = useSharedPrompts({ question, sources: [...selected], apply: (p) => { applyTemplate(p); setNaming(null); } });
  const usable = sources.filter((s) => s.available && allowedSource(s.id)).map((s) => s.id);
  const schedules = useSchedules({
    caseId, question, sources: usable.filter((s) => selected.has(s)), all: usable.length > 0 && usable.every((s) => selected.has(s)), compare: others.ids,
    canAsk: !!info?.ai.enabled && !!info?.policy.allowed && !!caseInfo && !caseInfo.case.closed, version: thread?.running,
    apply: (p) => { applyTemplate(p.sources.length ? p : { ...p, sources: usable }); setNaming(null); }, open: go,
  });

  async function savePrompt() {
    if (!naming?.title.trim() || !question.trim()) return;
    setError(null);
    try {
      const b = await json<{ prompt: SavedPrompt }>(await fetch(`/api/ai-analyst/prompts${naming.id ? `/${naming.id}` : ""}`, {
        method: naming.id ? "PUT" : "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ title: naming.title, prompt: question, sources: [...selected] }),
      }));
      setMine((p) => [...p.filter((x) => x.id !== b.prompt.id), b.prompt].sort((x, y) => x.title.localeCompare(y.title)));
      setNaming(null);
    } catch (e) { setError((e as Error).message); }
  }

  async function removePrompt(p: SavedPrompt) {
    if (!confirm(`Delete your prompt "${p.title}"?`)) return;
    try {
      await json(await fetch(`/api/ai-analyst/prompts/${p.id}`, { method: "DELETE" }));
      setMine((l) => l.filter((x) => x.id !== p.id));
      if (naming?.id === p.id) setNaming(null);
    } catch (e) { setError((e as Error).message); }
  }

  async function send() {
    const q = question.trim();
    if (!q || !caseInfo || !canAsk) return;
    setBusy(true); setError(null);
    try {
      const asked = { question: q, sources: [...selected].filter((s) => available.has(s)) };
      const body = JSON.stringify(convId || !others.ids.length ? asked : { ...asked, compare: others.ids });
      const headers = { "content-type": "application/json" };
      if (convId) {
        await json(await fetch(`/api/ai-analyst/conversations/${convId}/messages`, { method: "POST", headers, body }));
        setQuestion("");
        await loadThread();
      } else {
        const r = await json<{ conversationId: string }>(await fetch(`/api/ai-analyst/cases/${caseInfo.case.id}/conversations`, { method: "POST", headers, body }));
        setQuestion("");
        go(caseInfo.case.id, r.conversationId);
        loadCase();
      }
    } catch (e) { setError((e as Error).message); }
    setBusy(false);
  }

  /** Puts an unanswered question back in the box, with its context, to change or send again. */
  function askAgain(answer: Message) {
    const list = thread?.messages ?? [];
    const q = list[list.findIndex((x) => x.id === answer.id) - 1];
    if (!q) return;
    setQuestion(q.content);
    const s = q.sources.filter((x) => available.has(x) && allowedSource(x));
    if (s.length) setSelected(new Set(s));
    box.current?.focus();
  }

  async function removeConversation(id: string) {
    if (!confirm("Delete this conversation? The audit log keeps a record of what was asked.")) return;
    try {
      await json(await fetch(`/api/ai-analyst/conversations/${id}`, { method: "DELETE" }));
      if (id === convId) go(caseId);
      loadCase();
    } catch (e) { setError((e as Error).message); }
  }

  const grouped = useMemo(() => {
    const g = new Map<string, Info["templates"]>();
    for (const t of [...(others.ids.length ? info?.crossCase.templates ?? [] : []), ...(info?.templates ?? [])]) g.set(t.group, [...(g.get(t.group) ?? []), t]);
    return [...g.entries()];
  }, [info, others.ids.length]);

  return (
    <div className="flex h-screen min-h-[560px]">
      {/* Cases and conversations */}
      <aside className="w-72 shrink-0 border-r border-zinc-800 flex flex-col">
        <div className="p-4 space-y-2 border-b border-zinc-800">
          <h1 className="text-sm font-semibold text-zinc-100 flex items-center gap-2"><Sparkles className="h-4 w-4 text-teal-400" /> AI Analyst</h1>
          <select value={caseId} onChange={(e) => go(e.target.value)} aria-label="Case" className="w-full rounded border border-zinc-800 bg-zinc-950 px-2 py-1.5 text-xs text-zinc-200">
            <option value="">{cases === null ? "Loading cases…" : "Choose a case…"}</option>
            {cases?.map((c) => <option key={c.id} value={c.id}>CASE-{String(c.caseSeq).padStart(4, "0")} {c.title}{c.status === "closed" ? " (closed)" : ""}</option>)}
          </select>
          {caseInfo && (
            <button onClick={() => go(caseId)} className="w-full flex items-center justify-center gap-1.5 rounded-md border border-zinc-700 px-2 py-1.5 text-xs text-zinc-300 hover:border-zinc-500 hover:text-white">
              <MessageSquarePlus className="h-3.5 w-3.5" /> New conversation
            </button>
          )}
        </div>
        <div className="flex-1 overflow-y-auto p-2 space-y-0.5">
          {caseId && schedules.list}
          {caseInfo?.conversations.length === 0 && <p className="px-2 py-4 text-xs text-zinc-600">No conversations about this case yet.</p>}
          {caseInfo?.conversations.map((c) => (
            <div key={c.id} className={`group flex items-start gap-1 rounded px-2 py-1.5 ${c.id === convId ? "bg-zinc-800/70" : "hover:bg-zinc-900"}`}>
              <button onClick={() => go(c.caseId, c.id)} className="flex-1 min-w-0 text-left">
                <p className="text-xs text-zinc-200 line-clamp-2">{c.title}</p>
                <p className="text-[10px] text-zinc-600 mt-0.5 truncate">{c.questions} question{c.questions === 1 ? "" : "s"}{c.cases > 1 ? ` · ${c.cases} cases` : ""} · {new Date(c.updatedAt).toLocaleDateString()} · {c.createdBy}</p>
              </button>
              {!caseInfo.case.closed && <button onClick={() => removeConversation(c.id)} title="Delete conversation" className="opacity-0 group-hover:opacity-100 text-zinc-600 hover:text-red-400 pt-0.5"><Trash2 className="h-3 w-3" /></button>}
            </div>
          ))}
        </div>
        {info && (
          <div className="border-t border-zinc-800 p-3 text-[11px] text-zinc-500 space-y-1">
            {info.ai.enabled ? <p>Model: <span className="text-zinc-300">{info.ai.model}</span> · {info.ai.provider}</p> : <p className="text-amber-300">AI is not set up. An administrator can set it up in <Link href="/settings/ai" className="underline">Settings → AI Analysis</Link>.</p>}
            {info.ai.enabled && (info.ai.external
              ? <p className="text-amber-300/90 flex gap-1"><AlertTriangle className="h-3 w-3 shrink-0 mt-0.5" /> Case data you select is sent to {info.ai.provider}, a service outside your network.{info.policy.masks.length > 0 && ` Masked first: ${info.policy.masks.join(", ")}.`}</p>
              : <p>Case data stays on your AI server{info.ai.host ? ` (${info.ai.host})` : ""}.</p>)}
          </div>
        )}
      </aside>

      {/* Thread and composer */}
      <main className="flex-1 min-w-0 flex flex-col">
        <div ref={scroller} className="flex-1 overflow-y-auto">
          <div className="max-w-4xl mx-auto px-6 py-5 space-y-5">
            {error && <p className="rounded border border-red-900/60 bg-red-950/30 px-3 py-2 text-xs text-red-300">{error}</p>}
            {!caseId && <><Intro />{schedules.list}</>}
            {caseInfo && !thread && <CaseOverview info={caseInfo} />}
            {thread?.messages.map((m, i) => m.role === "user"
              ? <Question key={m.id} m={m} sources={info?.sources ?? []} />
              : <Answer key={m.id} m={m} closed={!!caseInfo?.case.closed} caseId={caseId} onStopped={loadThread} question={thread.messages[i - 1]?.content ?? ""} compared={thread.conversation.compared} onAskAgain={() => askAgain(m)} />)}
            <div ref={bottom} />
          </div>
        </div>

        {caseInfo && (
          <div className="border-t border-zinc-800 bg-zinc-950/80">
            <div className="max-w-4xl mx-auto px-6 py-3 space-y-2">
              {caseInfo.case.closed && <p className="text-xs text-amber-300">This case is closed: its conversations can be read, but no new questions asked.</p>}
              {info && !info.policy.allowed && <p className="text-xs text-amber-300">{info.policy.reason ?? "Your organization's AI policy does not allow you to ask questions."}</p>}
              {others.picker}
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[11px] text-zinc-500 mr-1">Context:</span>
                {sources.map((s) => {
                  const on = selected.has(s.id), usable = s.available && allowedSource(s.id);
                  return (
                    <button key={s.id} disabled={!usable} onClick={() => setSelected((p) => { const n = new Set(p); if (n.has(s.id)) n.delete(s.id); else n.add(s.id); return n; })}
                      title={usable ? `${info?.sources.find((x) => x.id === s.id)?.description ?? ""}\n${s.summary}` : s.available ? "Not allowed by your organization's AI policy" : "No data of this kind in the case"}
                      className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] transition-colors ${!usable ? "border-zinc-900 text-zinc-700 cursor-not-allowed" : on ? "border-teal-600 bg-teal-950/50 text-teal-200" : "border-zinc-700 text-zinc-400 hover:border-zinc-500"}`}>
                      {on && usable && <Check className="h-3 w-3" />}{s.label}<span className="text-zinc-500">{s.count.toLocaleString()}</span>
                    </button>
                  );
                })}
              </div>
              <div className="relative">
                {showPrompts && (
                  <div className="absolute bottom-full mb-2 left-0 right-0 max-h-80 overflow-y-auto rounded-lg border border-zinc-700 bg-zinc-900 p-3 shadow-xl z-10 grid gap-3 sm:grid-cols-2">
                    <div className="space-y-1 sm:col-span-2">
                      <p className="text-[10px] uppercase tracking-wide text-zinc-500">My prompts</p>
                      {!mine.length && <p className="px-2 py-1 text-[11px] text-zinc-500">None yet. Write a question below, then click Save prompt to keep it here.</p>}
                      <div className="grid sm:grid-cols-2">
                        {mine.map((p) => (
                          <div key={p.id} className="group flex items-start gap-1 rounded hover:bg-zinc-800">
                            <button onClick={() => { applyTemplate(p); setNaming(null); }} className="flex-1 min-w-0 text-left px-2 py-1.5">
                              <p className="text-xs text-zinc-200 truncate">{p.title}</p>
                              <p className="text-[10px] text-zinc-500 truncate">{p.prompt}</p>
                            </button>
                            <button onClick={() => { applyTemplate(p); setNaming({ id: p.id, title: p.title }); }} title="Change this prompt" className="p-1.5 text-zinc-500 hover:text-zinc-200"><Pencil className="h-3 w-3" /></button>
                            <button onClick={() => removePrompt(p)} title="Delete this prompt" className="p-1.5 text-zinc-500 hover:text-red-400"><Trash2 className="h-3 w-3" /></button>
                          </div>
                        ))}
                      </div>
                    </div>
                    {shared.panel}
                    {grouped.map(([group, list]) => (
                      <div key={group} className="space-y-1">
                        <p className="text-[10px] uppercase tracking-wide text-zinc-500">{group}</p>
                        {list.map((t) => {
                          const missing = t.sources.filter((s) => !available.has(s));
                          return (
                            <button key={t.id} onClick={() => applyTemplate(t)} className="w-full text-left rounded px-2 py-1.5 hover:bg-zinc-800">
                              <p className="text-xs text-zinc-200">{t.title}</p>
                              <p className="text-[10px] text-zinc-500">{t.sources.map((s) => info?.sources.find((x) => x.id === s)?.label ?? s).join(" · ")}{missing.length === t.sources.length ? " (no matching data in this case)" : ""}</p>
                            </button>
                          );
                        })}
                      </div>
                    ))}
                  </div>
                )}
                <textarea ref={box} value={question} onChange={(e) => setQuestion(e.target.value)} rows={3} maxLength={4000}
                  onKeyDown={(e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); send(); } }}
                  placeholder={thread ? "Ask a follow-up question…" : others.ids.length ? "Ask about these cases, or start from a suggested prompt…" : "Ask about this case, or start from a suggested prompt…"}
                  className="w-full resize-none rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-2 pr-24 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-teal-600 focus:outline-none" />
                <button onClick={send} disabled={!canAsk || !question.trim() || !selected.size}
                  className="absolute right-2 bottom-2.5 flex items-center gap-1.5 rounded-md bg-teal-600 px-3 py-1.5 text-xs text-white hover:bg-teal-500 disabled:opacity-40">
                  {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Send className="h-3.5 w-3.5" />} Ask
                </button>
              </div>
              {schedules.form ?? shared.form}
              {naming && !shared.editing && !schedules.editing && (
                <form onSubmit={(e) => { e.preventDefault(); savePrompt(); }} className="flex items-center gap-2 text-[11px]">
                  <input autoFocus value={naming.title} onChange={(e) => setNaming({ ...naming, title: e.target.value })} maxLength={80} placeholder="Name this prompt" aria-label="Prompt name"
                    className="flex-1 max-w-sm rounded border border-zinc-700 bg-zinc-950 px-2 py-1 text-xs text-zinc-200 focus:border-teal-600 focus:outline-none" />
                  <button type="submit" disabled={!naming.title.trim() || !question.trim() || !selected.size} className="rounded-md bg-teal-600 px-2.5 py-1 text-white hover:bg-teal-500 disabled:opacity-40">{naming.id ? "Save changes" : "Save"}</button>
                  <button type="button" onClick={() => setNaming(null)} className="rounded-md border border-zinc-800 px-2.5 py-1 text-zinc-400 hover:text-zinc-200">Close</button>
                  <span className="text-zinc-600">Saves the question above and the selected context. Only you see it.</span>
                </form>
              )}
              <div className="flex items-center gap-4 text-[11px] text-zinc-600">
                <button onClick={() => setShowPrompts((v) => !v)} className="inline-flex items-center gap-1 text-zinc-400 hover:text-zinc-200">
                  <Sparkles className="h-3 w-3" /> Prompts <ChevronDown className={`h-3 w-3 transition-transform ${showPrompts ? "rotate-180" : ""}`} />
                </button>
                {!naming && !shared.editing && !schedules.editing && question.trim() && <button onClick={() => setNaming({ title: "" })} className="inline-flex items-center gap-1 text-zinc-400 hover:text-zinc-200"><BookmarkPlus className="h-3 w-3" /> Save prompt</button>}
                {!naming && !schedules.editing && question.trim() && shared.button}
                {!naming && !shared.editing && question.trim() && schedules.button}
                <span className="ml-auto">{thread?.running ? "Answering… you can leave this page and come back." : "Ctrl+Enter to ask · the agents read only the selected sources"}</span>
              </div>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}

function Intro() {
  return (
    <div className="mx-auto max-w-xl py-16 text-center space-y-3">
      <Bot className="mx-auto h-10 w-10 text-teal-500" />
      <h2 className="text-lg font-semibold text-zinc-100">Ask questions about a case</h2>
      <p className="text-sm text-zinc-400">Choose a case and the data the AI may read: findings, logs, memory, network captures, host artifacts. A planning agent decides what to look at, source agents read it, and the answer cites the records it rests on, so you can check every claim.</p>
      <p className="text-xs text-zinc-600">AI answers can be wrong. Treat them as leads, and confirm them against the cited evidence.</p>
    </div>
  );
}

function CaseOverview({ info }: { info: CaseInfo }) {
  const have = info.manifest.sources.filter((s) => s.available);
  return (
    <div className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-4 space-y-2">
      <p className="text-sm text-zinc-100"><Link href={`/cases/${info.case.id}`} className="hover:underline">{info.case.ref} {info.case.title}</Link></p>
      {info.manifest.hosts.length > 0 && <p className="text-xs text-zinc-500">Hosts: {info.manifest.hosts.join(", ")}</p>}
      {have.length ? (
        <ul className="text-xs text-zinc-400 space-y-0.5">{have.map((s) => <li key={s.id}><span className="text-zinc-300">{s.label}:</span> {s.summary}</li>)}</ul>
      ) : <p className="text-xs text-zinc-500">This case has no analysed data yet. Upload an investigation or run an analysis first.</p>}
    </div>
  );
}

function Question({ m, sources }: { m: Message; sources: Info["sources"] }) {
  return (
    <div className="flex gap-3">
      <div className="h-7 w-7 shrink-0 rounded-full bg-zinc-800 flex items-center justify-center"><User className="h-3.5 w-3.5 text-zinc-400" /></div>
      <div className="min-w-0 pt-0.5">
        <p className="text-sm text-zinc-100 whitespace-pre-wrap">{m.content}</p>
        <p className="text-[10px] text-zinc-600 mt-1">Context: {m.sources.map((s) => sources.find((x) => x.id === s)?.label ?? s).join(", ")}</p>
        {m.changes && (
          <div className="mt-2 rounded border border-zinc-800 bg-zinc-900/50 px-2.5 py-1.5 text-[11px] text-zinc-400">
            <p className="flex items-center gap-1.5 text-zinc-300"><CalendarClock className="h-3 w-3 text-teal-400" /> Asked on schedule, {new Date(m.createdAt).toLocaleString()}</p>
            {m.changes.since && <p className="mt-1">{m.changes.lines.length ? `New since ${new Date(m.changes.since).toLocaleString()}:` : `Nothing new in the case since ${new Date(m.changes.since).toLocaleString()}.`}</p>}
            {m.changes.lines.length > 0 && <ul className="list-disc pl-4">{m.changes.lines.map((l, i) => <li key={i}>{l}</li>)}</ul>}
          </div>
        )}
      </div>
    </div>
  );
}

function Answer({ m, closed, caseId, question, compared, onStopped, onAskAgain }: { m: Message; closed: boolean; caseId: string; question: string; compared: ComparedCase[]; onStopped: () => Promise<void>; onAskAgain: () => void }) {
  const running = !["complete", "failed", "cancelled"].includes(m.status);
  const [stopping, setStopping] = useState(false);
  const [toReport, setToReport] = useState(false);
  const [showTrace, setShowTrace] = useState(false);
  const [showCites, setShowCites] = useState(false);
  const [taskPick, setTaskPick] = useState<string[] | null>(null);
  const [saved, setSaved] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const cites = m.citations ?? {};
  const steps = useMemo(() => (m.status === "complete" ? nextSteps(m.content) : []), [m.status, m.content]);
  const elapsed = m.completedAt && m.startedAt ? Math.round((new Date(m.completedAt).getTime() - new Date(m.startedAt).getTime()) / 1000) : null;

  async function stop() {
    setErr(null); setStopping(true);
    try { await json(await fetch(`/api/ai-analyst/messages/${m.id}/cancel`, { method: "POST" })); }
    catch (e) { setErr((e as Error).message); }
    await onStopped();
    setStopping(false);
  }

  async function save(body: object, done: string) {
    setErr(null);
    try { await json(await fetch(`/api/ai-analyst/messages/${m.id}/save`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) })); setSaved(done); setTaskPick(null); }
    catch (e) { setErr((e as Error).message); }
  }

  return (
    <div className="flex gap-3">
      <div className="h-7 w-7 shrink-0 rounded-full bg-teal-950 border border-teal-800 flex items-center justify-center"><Bot className="h-3.5 w-3.5 text-teal-300" /></div>
      <div className="min-w-0 flex-1 rounded-lg border border-zinc-800 bg-zinc-900/40 px-4 py-3">
        {running && (
          <div className="space-y-2">
            <div className="flex items-center justify-between gap-3">
              <p className="text-xs text-teal-300 flex items-center gap-2"><Loader2 className="h-3.5 w-3.5 animate-spin" /> {m.status === "writing" && !m.content ? "Lead analyst reading the evidence" : STATUS_LABEL[m.status] ?? "Working"}…</p>
              <button onClick={stop} disabled={stopping} className="inline-flex items-center gap-1.5 rounded-md border border-zinc-700 px-2 py-1 text-[11px] text-zinc-300 hover:border-red-500/60 hover:text-red-300 disabled:opacity-50">
                {stopping ? <Loader2 className="h-3 w-3 animate-spin" /> : <Square className="h-3 w-3" />} {stopping ? "Cancelling…" : "Cancel"}
              </button>
            </div>
            <TraceList trace={m.trace ?? []} />
            {m.content && <div aria-live="off" className="border-t border-zinc-800/80 pt-1"><AnswerMarkdown text={m.content} citations={cites} /><span className="inline-block h-3.5 w-1.5 animate-pulse bg-teal-400/80" /></div>}
          </div>
        )}
        {m.status === "cancelled" && (
          <div className="space-y-2">
            <div className="flex items-center justify-between gap-3">
              <p className="text-xs text-zinc-400 flex items-center gap-2"><Square className="h-3.5 w-3.5 shrink-0" /> {m.error ?? "Stopped."}</p>
              {!closed && <AskAgain onClick={onAskAgain} />}
            </div>
            <TraceList trace={m.trace ?? []} />
            {m.content && <Unfinished text={m.content} cites={cites} />}
          </div>
        )}
        {m.status !== "complete" && err && <p className="mt-1.5 text-[11px] text-red-300">{err}</p>}
        {m.status === "failed" && (
          <div className="space-y-2">
            <p className="text-xs text-red-300 flex items-start gap-2"><CircleX className="h-3.5 w-3.5 shrink-0 mt-px" /> {m.error ?? "The answer failed."}</p>
            {!closed && <AskAgain onClick={onAskAgain} />}
            {(m.trace?.length ?? 0) > 0 && <TraceList trace={m.trace ?? []} />}
            {m.content && <Unfinished text={m.content} cites={cites} />}
          </div>
        )}
        {m.status === "complete" && (
          <>
            <AnswerMarkdown text={m.content} citations={cites} />
            <div className="mt-3 pt-2 border-t border-zinc-800/80 flex flex-wrap items-center gap-x-3 gap-y-1.5 text-[11px] text-zinc-500">
              <span>{m.model}{elapsed !== null ? ` · ${elapsed}s` : ""} · AI output: verify against the cited records</span>
              <span className="flex-1" />
              <button onClick={() => setShowTrace((v) => !v)} className="inline-flex items-center gap-0.5 hover:text-zinc-300">{showTrace ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />} How this was answered</button>
              {Object.keys(cites).length > 0 && <button onClick={() => setShowCites((v) => !v)} className="inline-flex items-center gap-0.5 hover:text-zinc-300">{showCites ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />} {Object.keys(cites).length} cited records</button>}
              <button onClick={() => { navigator.clipboard.writeText(m.content); setCopied(true); setTimeout(() => setCopied(false), 1500); }} className="inline-flex items-center gap-1 hover:text-zinc-300">{copied ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />} Copy</button>
              {!closed && <button onClick={() => save({ as: "note" }, "Saved as a case note.")} className="inline-flex items-center gap-1 hover:text-zinc-300"><NotebookPen className="h-3 w-3" /> Save as note</button>}
              {!closed && steps.length > 0 && <button onClick={() => setTaskPick(taskPick ? null : steps)} className="inline-flex items-center gap-1 hover:text-zinc-300"><ClipboardList className="h-3 w-3" /> Create tasks</button>}
              {!closed && <button onClick={() => setToReport((v) => !v)} className="inline-flex items-center gap-1 hover:text-zinc-300"><FileText className="h-3 w-3" /> Add to report</button>}
            </div>
            {saved && <p className="mt-1.5 text-[11px] text-teal-300">{saved} <Link href={`/cases/${caseId}`} className="underline">Open the case</Link></p>}
            {err && <p className="mt-1.5 text-[11px] text-red-300">{err}</p>}
            {toReport && compared.length > 0 && <p className="mt-2 flex gap-1.5 text-[11px] text-amber-300/90"><AlertTriangle className="mt-px h-3 w-3 shrink-0" /> This answer holds information from {compared.map((c) => c.ref).join(", ")}. Check what this case&apos;s report may say about {compared.length === 1 ? "that case" : "those cases"}.</p>}
            {toReport && <AddToReport messageId={m.id} caseId={caseId} question={question} onClose={() => setToReport(false)} />}
            {taskPick && (
              <div className="mt-2 rounded border border-zinc-800 bg-zinc-950/60 p-3 space-y-1.5">
                <p className="text-xs text-zinc-300">Create case tasks from the next steps:</p>
                {steps.map((s) => (
                  <label key={s} className="flex items-start gap-2 text-xs text-zinc-400">
                    <input type="checkbox" className="mt-0.5" checked={taskPick.includes(s)} onChange={(e) => setTaskPick((p) => (e.target.checked ? [...(p ?? []), s] : (p ?? []).filter((x) => x !== s)))} />
                    {s}
                  </label>
                ))}
                <button disabled={!taskPick.length} onClick={() => save({ as: "tasks", tasks: taskPick }, `${taskPick.length} task${taskPick.length === 1 ? "" : "s"} created.`)} className="rounded-md bg-teal-600 px-2.5 py-1 text-xs text-white hover:bg-teal-500 disabled:opacity-40">Create {taskPick.length} task{taskPick.length === 1 ? "" : "s"}</button>
              </div>
            )}
            {showTrace && <div className="mt-2"><TraceList trace={m.trace ?? []} /></div>}
            {showCites && (
              <ul className="mt-2 space-y-1 text-[11px]">
                {Object.entries(cites).map(([id, c]) => (
                  <li key={id} className="flex gap-2">
                    <span className="font-mono text-teal-400 w-10 shrink-0">{id}</span>
                    {compared.length > 0 && <span className="text-zinc-500 w-20 shrink-0">{c.caseRef ?? ""}</span>}
                    <span className="text-zinc-500 w-28 shrink-0">{kindLabel(c.kind)}</span>
                    <span className="text-zinc-300 min-w-0 truncate">{c.href ? <Link href={c.href} target="_blank" className="hover:underline">{c.label}</Link> : c.label}{c.detail ? <span className="text-zinc-600"> · {c.detail}</span> : null}</span>
                  </li>
                ))}
              </ul>
            )}
          </>
        )}
      </div>
    </div>
  );
}

/** What a stopped or failed answer had written. */
function Unfinished({ text, cites }: { text: string; cites: Record<string, Citation> }) {
  return (
    <div className="border-t border-zinc-800/80 pt-2 opacity-70">
      <p className="text-[11px] text-amber-300/90">Unfinished: the answer stopped here, and its conclusion may be missing.</p>
      <AnswerMarkdown text={text} citations={cites} />
    </div>
  );
}

function AskAgain({ onClick }: { onClick: () => void }) {
  return (
    <button onClick={onClick} title="Put the question back in the box, to change or send again" className="inline-flex shrink-0 items-center gap-1.5 rounded-md border border-zinc-700 px-2 py-1 text-[11px] text-zinc-300 hover:border-zinc-500 hover:text-white">
      <RotateCcw className="h-3 w-3" /> Edit and ask again
    </button>
  );
}

function TraceList({ trace }: { trace: TraceStep[] }) {
  if (!trace.length) return null;
  return (
    <ol className="space-y-1 text-[11px]">
      {trace.map((t, i) => (
        <li key={i} className="flex items-start gap-2">
          {t.status === "running" ? <Loader2 className="h-3 w-3 mt-px shrink-0 animate-spin text-teal-400" /> : t.status === "done" ? <CheckCircle2 className="h-3 w-3 mt-px shrink-0 text-zinc-500" /> : <CircleX className="h-3 w-3 mt-px shrink-0 text-red-400" />}
          <span className="min-w-0">
            <span className="text-zinc-300">{t.label}</span>
            <span className="text-zinc-500"> · {t.detail}</span>
            {t.rows !== undefined && <span className="text-zinc-500"> · {t.rows} rows{t.total && t.total > t.rows ? ` of ${t.total.toLocaleString()}` : ""}</span>}
            {t.seconds !== undefined && <span className="text-zinc-600"> · {t.seconds}s</span>}
            {t.note && <span className={t.status === "failed" ? "text-red-400" : "text-zinc-600"}> · {t.note}</span>}
          </span>
        </li>
      ))}
    </ol>
  );
}
