"use client";
/** The editor's Comments panel: threads on quoted text, replies, resolving. */
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { Editor } from "@tiptap/react";
import { Check, Loader2, MessageSquarePlus, RotateCcw, Trash2, X } from "lucide-react";
import { anchorOfDomSelection, commentPositions, setComments, type Anchor } from "./comments";

type C = {
  id: string; parentId: string | null; quote: string | null; prefix: string | null; suffix: string | null; body: string; revision: number;
  author: string | null; mine: boolean; createdAt: string; editedAt: string | null; resolvedAt: string | null; resolvedBy: string | null;
};

const when = (s: string) => new Date(s).toLocaleString();
const showQuote = (q: string) => { const t = q.replace(/￼/g, "…"); return t.length > 160 ? t.slice(0, 160) + "…" : t; };

export function CommentsPanel({ reportId, editor, canComment, onClose, onCount, startDraft }: {
  reportId: string; editor: Editor; canComment: boolean; onClose: () => void;
  onCount: (open: number) => void;
  /** Bumped by the editor's Comment button: start a comment on the selected text. */
  startDraft: number;
}) {
  const [comments, setList] = useState<C[] | null>(null);
  const [active, setActive] = useState<string | null>(null);
  const [showResolved, setShowResolved] = useState(false);
  const [draft, setDraft] = useState<{ anchor: Anchor; body: string } | null>(null);
  const [reply, setReply] = useState<{ id: string; body: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const lastAnchor = useRef<Anchor | null>(null);

  const load = useCallback(async () => {
    const b = await fetch(`/api/reports/studio/${reportId}/comments`).then((r) => r.json()).catch(() => ({}));
    setList(b.comments ?? []);
  }, [reportId]);
  useEffect(() => { load(); }, [load]);

  // Remember the last text selected in the report: clicking a button can clear the selection.
  useEffect(() => {
    const onSel = () => { const a = anchorOfDomSelection(editor); if (!("error" in a)) lastAnchor.current = a; };
    document.addEventListener("selectionchange", onSel);
    return () => document.removeEventListener("selectionchange", onSel);
  }, [editor]);

  const threads = useMemo(() => (comments ?? []).filter((c) => !c.parentId), [comments]);
  const open = useMemo(() => threads.filter((t) => !t.resolvedAt), [threads]);
  const [, setTick] = useState(0);
  useEffect(() => { onCount(open.length); }, [open.length, onCount]);

  // Highlight the open threads' text (and the one selected).
  useEffect(() => {
    if (editor.isDestroyed) return;
    setComments(editor, open.map((t) => ({ id: t.id, quote: t.quote, prefix: t.prefix, suffix: t.suffix })), active);
    setTick((n) => n + 1); // re-read the positions the highlights were found at
  }, [editor, open, active]);
  useEffect(() => () => { if (!editor.isDestroyed) setComments(editor, [], null); }, [editor]);

  // A click on highlighted text selects its thread.
  useEffect(() => {
    const dom = editor.view.dom;
    const onClick = (e: MouseEvent) => {
      const el = (e.target as HTMLElement).closest?.("[data-comment-id]");
      if (el) { const id = el.getAttribute("data-comment-id"); setActive(id); document.getElementById(`comment-${id}`)?.scrollIntoView({ block: "nearest", behavior: "smooth" }); }
    };
    dom.addEventListener("click", onClick);
    return () => dom.removeEventListener("click", onClick);
  }, [editor]);

  const begin = useCallback(() => {
    setError(null);
    const a = anchorOfDomSelection(editor);
    const anchor = "error" in a ? lastAnchor.current : a;
    if (!anchor) { setError("error" in a ? a.error : "Select the text to comment on."); return; }
    setDraft({ anchor, body: "" });
  }, [editor]);
  useEffect(() => { if (startDraft > 0 && canComment) begin(); }, [startDraft, canComment, begin]);

  async function post(body: Record<string, unknown>) {
    setBusy(true); setError(null);
    const res = await fetch(`/api/reports/studio/${reportId}/comments`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    const b = await res.json().catch(() => ({}));
    setBusy(false);
    if (!res.ok) { setError(b.error ?? "Could not post the comment."); return false; }
    await load();
    return b.comment?.id as string;
  }
  async function patch(id: string, body: Record<string, unknown>) {
    const res = await fetch(`/api/reports/studio/${reportId}/comments/${id}`, { method: "PATCH", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    if (!res.ok) setError((await res.json().catch(() => ({}))).error ?? "Could not change the comment.");
    load();
  }
  async function remove(c: C) {
    if (!confirm(c.parentId ? "Delete this reply?" : "Delete this comment and its replies?")) return;
    const res = await fetch(`/api/reports/studio/${reportId}/comments/${c.id}`, { method: "DELETE" });
    if (!res.ok) setError((await res.json().catch(() => ({}))).error ?? "Could not delete it.");
    load();
  }
  function goTo(t: C) {
    setActive(t.id);
    const r = commentPositions(editor).get(t.id);
    if (!r) return;
    const at = editor.view.domAtPos(r.from).node as HTMLElement;
    (at.nodeType === 1 ? at : at.parentElement)?.scrollIntoView({ block: "center", behavior: "smooth" });
  }

  const where = commentPositions(editor);
  const shown = (showResolved ? threads : open).slice().sort((a, b) => (where.get(a.id)?.from ?? 1e12) - (where.get(b.id)?.from ?? 1e12));

  return (
    <aside className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-3 text-xs space-y-2 self-start max-h-[85vh] overflow-y-auto">
      <div className="flex items-center justify-between"><p className="text-zinc-200 font-medium">Comments</p><button onClick={onClose} title="Close" className="text-zinc-500"><X className="h-3.5 w-3.5" /></button></div>
      {canComment ? (
        draft ? (
          <div className="space-y-1.5 rounded border border-amber-800/60 bg-amber-950/20 p-2">
            <p className="text-zinc-400">On <span className="italic text-amber-200">&ldquo;{showQuote(draft.anchor.quote)}&rdquo;</span></p>
            <textarea autoFocus value={draft.body} onChange={(e) => setDraft({ ...draft, body: e.target.value })} rows={3} placeholder="Your comment" className="w-full rounded border border-zinc-800 bg-zinc-950 px-2 py-1 text-zinc-200" />
            <div className="flex gap-2">
              <button disabled={busy || !draft.body.trim()} onClick={async () => { const id = await post({ ...draft.anchor, body: draft.body }); if (id) { setDraft(null); setActive(id); } }} className="flex items-center gap-1 rounded bg-teal-600 px-2 py-0.5 text-white disabled:opacity-50">{busy && <Loader2 className="h-3 w-3 animate-spin" />} Comment</button>
              <button onClick={() => setDraft(null)} className="text-zinc-500">Cancel</button>
            </div>
          </div>
        ) : (
          <button onMouseDown={(e) => e.preventDefault()} onClick={begin} className="flex w-full items-center justify-center gap-1.5 rounded border border-zinc-700 px-2 py-1.5 text-zinc-200 hover:border-zinc-500"><MessageSquarePlus className="h-3.5 w-3.5" /> Comment on the selected text</button>
        )
      ) : <p className="text-zinc-500">Comments can&apos;t be added to a final report or a closed case&apos;s reports.</p>}
      {error && <p className="text-red-400">{error}</p>}

      <label className="flex items-center gap-1.5 text-zinc-500"><input type="checkbox" checked={showResolved} onChange={(e) => setShowResolved(e.target.checked)} className="accent-teal-500" /> Show resolved ({threads.length - open.length})</label>
      {comments === null ? <Loader2 className="h-4 w-4 animate-spin text-zinc-500" /> : shown.length === 0 ? <p className="text-zinc-600">{open.length ? "" : "No open comments."}</p> : (
        <ul className="space-y-2">
          {shown.map((t) => {
            const replies = (comments ?? []).filter((c) => c.parentId === t.id);
            const orphan = !where.has(t.id) && !t.resolvedAt;
            return (
              <li key={t.id} id={`comment-${t.id}`} onClick={() => goTo(t)} className={`rounded border p-2 space-y-1.5 cursor-pointer ${active === t.id ? "border-amber-600 bg-amber-950/20" : "border-zinc-800 hover:border-zinc-700"} ${t.resolvedAt ? "opacity-60" : ""}`}>
                {t.quote && <p className="italic text-zinc-400 break-words">&ldquo;{showQuote(t.quote)}&rdquo;{orphan && <span className="not-italic ml-1 rounded bg-zinc-800 px-1 text-zinc-500">text no longer in the report</span>}</p>}
                {[t, ...replies].map((c) => (
                  <div key={c.id} className={c.parentId ? "border-l border-zinc-800 pl-2" : ""}>
                    <p className="text-zinc-200 whitespace-pre-wrap break-words">{c.body}</p>
                    <p className="text-zinc-600">{c.author ?? "?"} · {when(c.createdAt)}{c.editedAt ? " · edited" : ""}
                      {c.mine && canComment && <button onClick={(e) => { e.stopPropagation(); remove(c); }} title="Delete" className="ml-1 align-middle text-zinc-600 hover:text-red-400"><Trash2 className="inline h-3 w-3" /></button>}</p>
                  </div>
                ))}
                {t.resolvedAt && <p className="text-zinc-500">Resolved by {t.resolvedBy ?? "?"} · {when(t.resolvedAt)}</p>}
                {canComment && (
                  <div className="flex flex-wrap items-center gap-2" onClick={(e) => e.stopPropagation()}>
                    {reply?.id === t.id ? (
                      <div className="w-full space-y-1">
                        <textarea autoFocus value={reply.body} onChange={(e) => setReply({ id: t.id, body: e.target.value })} rows={2} placeholder="Reply" className="w-full rounded border border-zinc-800 bg-zinc-950 px-2 py-1 text-zinc-200" />
                        <div className="flex gap-2"><button disabled={busy || !reply.body.trim()} onClick={async () => { if (await post({ parentId: t.id, body: reply.body })) setReply(null); }} className="rounded bg-teal-600 px-2 py-0.5 text-white disabled:opacity-50">Reply</button><button onClick={() => setReply(null)} className="text-zinc-500">Cancel</button></div>
                      </div>
                    ) : <button onClick={() => setReply({ id: t.id, body: "" })} className="text-zinc-400 hover:text-zinc-100">Reply</button>}
                    {reply?.id !== t.id && (t.resolvedAt
                      ? <button onClick={() => patch(t.id, { resolved: false })} className="flex items-center gap-1 text-zinc-400 hover:text-zinc-100"><RotateCcw className="h-3 w-3" /> Reopen</button>
                      : <button onClick={() => patch(t.id, { resolved: true })} className="flex items-center gap-1 text-teal-300 hover:text-teal-200"><Check className="h-3 w-3" /> Resolve</button>)}
                  </div>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </aside>
  );
}
