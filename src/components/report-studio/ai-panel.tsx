"use client";
/** The editor's AI panel: draft the section the cursor is in from the case's data, preview it,
 *  and insert it (or not). */
import { useEffect, useState } from "react";
import type { Editor } from "@tiptap/react";
import { AlertTriangle, Loader2, RefreshCw, Sparkles, X } from "lucide-react";
import type { JNode } from "@/lib/report-studio/doc";

type Info = { enabled: boolean; provider: string; model: string; external: boolean; host: string | null; policy?: { allowed: boolean; reason: string | null; masks: string[] } };
type Draft = { nodes: JNode[]; cited: number; toConfirm: number; model: string; seconds: number };

/** The heading above the cursor (the section the cursor is in), with its position. */
function sectionAt(editor: Editor): { title: string; pos: number; level: number } | null {
  let found: { title: string; pos: number; level: number } | null = null;
  const at = editor.state.selection.from;
  editor.state.doc.forEach((node, pos) => {
    if (pos <= at && node.type.name === "heading") found = { title: node.textContent.trim(), pos, level: Number(node.attrs.level ?? 1) };
  });
  return found;
}

const isPlaceholder = (n: { type: { name: string }; childCount: number; forEach: (f: (c: { isText: boolean; marks: readonly { type: { name: string } }[] }) => void) => void }) => {
  if (n.type.name !== "paragraph" || n.childCount === 0) return false;
  let all = true;
  n.forEach((c) => { if (!c.isText || !c.marks.some((m) => m.type.name === "italic")) all = false; });
  return all;
};

function Preview({ nodes }: { nodes: JNode[] }) {
  const inline = (ns: JNode[] | undefined) => (ns ?? []).map((n, i) => n.type === "citation"
    ? <span key={i} className="mx-0.5 rounded bg-teal-100 px-1 text-[11px] text-teal-900">{String((n.attrs as Record<string, unknown>).label).slice(0, 40)}</span>
    : (n.marks ?? []).some((m) => m.type === "bold") ? <strong key={i}>{n.text}</strong> : <span key={i}>{n.text}</span>);
  return (
    <div className="max-h-[50vh] overflow-y-auto rounded bg-white p-3 text-[13px] leading-relaxed text-zinc-900 space-y-2">
      {nodes.map((n, i) => n.type === "paragraph" ? <p key={i}>{inline(n.content)}</p>
        : n.type === "bulletList" || n.type === "orderedList" ? (
          <ul key={i} className={n.type === "orderedList" ? "list-decimal pl-5" : "list-disc pl-5"}>
            {(n.content ?? []).map((li, j) => <li key={j}>{inline(li.content?.[0]?.content)}</li>)}
          </ul>
        ) : null)}
    </div>
  );
}

export function AiPanel({ reportId, editor, onClose, onUsed }: { reportId: string; editor: Editor; onClose: () => void; onUsed: () => void }) {
  const [info, setInfo] = useState<Info | null>(null);
  const [section, setSection] = useState(() => sectionAt(editor));
  const [instruction, setInstruction] = useState("");
  const [draft, setDraft] = useState<Draft | null>(null);
  const [busy, setBusy] = useState(false);
  const [elapsed, setElapsed] = useState(0);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => { fetch(`/api/reports/studio/${reportId}/ai-draft`).then((r) => r.json()).then(setInfo).catch(() => setInfo(null)); }, [reportId]);
  useEffect(() => {
    const upd = () => { if (!busy) setSection(sectionAt(editor)); };
    editor.on("selectionUpdate", upd);
    return () => { editor.off("selectionUpdate", upd); };
  }, [editor, busy]);
  useEffect(() => {
    if (!busy) return;
    const t0 = Date.now(); const id = setInterval(() => setElapsed(Math.round((Date.now() - t0) / 1000)), 1000);
    return () => clearInterval(id);
  }, [busy]);

  async function run() {
    if (!section) return;
    setBusy(true); setError(null); setDraft(null); setElapsed(0);
    const res = await fetch(`/api/reports/studio/${reportId}/ai-draft`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ section: section.title, instruction: instruction.trim() || undefined, content: editor.getJSON() }) });
    const b = await res.json().catch(() => ({}));
    setBusy(false);
    if (!res.ok) { setError(b.error ?? "The draft failed."); return; }
    setDraft(b);
  }

  function insert() {
    if (!draft || !section) return;
    // Replace the section's placeholder (the italic guidance the template wrote), or insert at the cursor.
    let target: { from: number; to: number } | null = null;
    let inSection = false;
    editor.state.doc.forEach((node, pos) => {
      if (target) return;
      if (pos === section.pos) { inSection = true; return; }
      if (!inSection) return;
      if (node.type.name === "heading" && Number(node.attrs.level ?? 1) <= section.level) { inSection = false; return; }
      if (isPlaceholder(node)) target = { from: pos, to: pos + node.nodeSize };
    });
    const chain = editor.chain().focus();
    if (target) chain.insertContentAt(target, draft.nodes).run();
    else chain.insertContent(draft.nodes).run();
    onUsed();
    setDraft(null);
  }

  return (
    <aside className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-3 text-xs space-y-2 self-start">
      <div className="flex items-center justify-between"><p className="text-zinc-200 font-medium flex items-center gap-1.5"><Sparkles className="h-3.5 w-3.5 text-violet-300" /> Draft with AI</p><button onClick={onClose} title="Close" className="text-zinc-500"><X className="h-3.5 w-3.5" /></button></div>
      {!info ? <Loader2 className="h-4 w-4 animate-spin text-zinc-500" /> : !info.enabled ? (
        <p className="text-zinc-400">AI drafting needs AI set up: an administrator can set it up in Settings → AI Analysis.</p>
      ) : info.policy && !info.policy.allowed ? (
        <p className="text-amber-300">{info.policy.reason}</p>
      ) : (
        <>
          <p className="text-zinc-400">Drafts the section the cursor is in from this case&apos;s findings, timeline, evidence and notes, in the report&apos;s language. Nothing changes until you insert it.</p>
          <div className="rounded border border-zinc-800 bg-zinc-950 px-2 py-1.5">
            <span className="text-zinc-500">Section: </span>
            {section ? <span className="text-zinc-100">{section.title}</span> : <span className="text-amber-300">put the cursor under a heading</span>}
          </div>
          <textarea value={instruction} onChange={(e) => setInstruction(e.target.value)} rows={2} placeholder="Optional: what to focus on, e.g. how the attacker got in" className="w-full rounded border border-zinc-800 bg-zinc-950 px-2 py-1 text-zinc-200" />
          <p className={info.external ? "text-amber-300 flex gap-1" : "text-zinc-500"}>
            {info.external && <AlertTriangle className="h-3.5 w-3.5 shrink-0" />}
            {info.external
              ? `Sends this case's findings, timeline, evidence list and the report's text to ${info.provider} (${info.model}), a service outside your network.${info.policy?.masks.length ? ` Masked first: ${info.policy.masks.join(", ")}.` : ""}`
              : `Sent to ${info.provider}${info.host ? ` at ${info.host}` : ""} (${info.model}).`}
          </p>
          <button onClick={run} disabled={busy || !section} className="flex w-full items-center justify-center gap-1.5 rounded-md bg-violet-700 px-3 py-1.5 text-white hover:bg-violet-600 disabled:opacity-50">
            {busy ? <><Loader2 className="h-3.5 w-3.5 animate-spin" /> Drafting… {elapsed}s</> : <><Sparkles className="h-3.5 w-3.5" /> Draft this section</>}
          </button>
          {busy && <p className="text-zinc-500">A local model can take a minute or two.</p>}
          {error && <p className="text-red-400">{error}</p>}
          {draft && (
            <div className="space-y-2">
              <Preview nodes={draft.nodes} />
              <p className="text-zinc-500">{draft.cited} citation{draft.cited === 1 ? "" : "s"} · {draft.toConfirm} point{draft.toConfirm === 1 ? "" : "s"} to confirm · {draft.seconds}s · {draft.model}</p>
              <p className="text-amber-200/90">Read every sentence and check it against the evidence before using it: AI drafts can be wrong. The next revision you save is marked AI-assisted.</p>
              <div className="flex gap-2">
                <button onClick={insert} className="rounded-md bg-teal-600 px-3 py-1 text-white hover:bg-teal-500">Insert</button>
                <button onClick={run} className="flex items-center gap-1 rounded-md border border-zinc-700 px-2 py-1 text-zinc-300"><RefreshCw className="h-3 w-3" /> Try again</button>
                <button onClick={() => setDraft(null)} className="text-zinc-500">Discard</button>
              </div>
            </div>
          )}
        </>
      )}
    </aside>
  );
}
