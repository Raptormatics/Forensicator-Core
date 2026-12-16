"use client";
/**
 * The Report Studio editor: TipTap with Forensicator's nodes, a toolbar, the panel to cite
 * and insert case data, autosave into the working copy, revisions, and export (PDF, Word, HTML,
 * Markdown, with masking).
 */
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { EditorContent, useEditor, type Editor } from "@tiptap/react";
import StarterKit from "@tiptap/starter-kit";
import { TableKit } from "@tiptap/extension-table";
import Image from "@tiptap/extension-image";
import {
  ArrowLeft, BadgeCheck, Sparkles, Bold, Code, Download, FileText, GitBranch, MessageSquare, MessageSquarePlus, Heading1, Heading2, Heading3, History, Image as ImageIcon, Italic, Link2, List, ListOrdered,
  Loader2, Minus, Quote, Redo2, Save, Scissors, Strikethrough, Table2, Underline, Undo2, X,
} from "lucide-react";
import { Citation, LiveBlock, PageBreak, type LiveRefresher } from "./extensions";
import { ExportDialog } from "./export-dialog";
import { COMMENTS_AVAILABLE, CommentsPanel, commentExtensions } from "./comments-slot";
import { ReviewSlot } from "./review-slot";
import { AiPanel } from "./ai-panel";
import type { ReviewInfo } from "@/lib/report-studio/review";
import { LIVE_TITLES, type CitationAttrs, type JNode, type LiveAttrs, type LiveKind } from "@/lib/report-studio/doc";
import styles from "./report-editor.module.css";

type Scope = { included: { label: string; count: number }[]; excluded: { label: string; count: number; reason: string }[]; rules: string[] };
type ReportInfo = {
  id: string; title: string; template: string; templateName: string; status: string; latestRevision: number; finalRevision: number | null;
  scope: Scope | null; workingAt: string | null; workingBy: string | null;
};
type Rev = { number: number; comment: string | null; createdBy: string | null; createdAt: string; aiAssisted: boolean };
type FinalFile = { format: string; sha256: string; sizeBytes: number; itemId: string | null; name: string | null };
type Final = { version: number; revision: number; finalizedAt: string; finalizedBy: string | null; approvedBy: string | null; folderId: string | null; note: string | null; files: FinalFile[] };
type Loaded = {
  report: ReportInfo; content: JNode | null; fromWorking: boolean; revisions: Rev[]; case: { id: string; caseSeq: number; title: string; closed: boolean };
  readOnly: boolean; lockedReason: string | null; finals: Final[]; review: ReviewInfo | null;
  canFinalise: { allowed: true } | { allowed: false; reason: string }; openComments: number;
};

const STATUS_LABEL: Record<string, string> = { draft: "Draft", in_review: "In review", finalising: "Being finalised", final: "Final" };

function extensions(refresh?: LiveRefresher) {
  return [
    StarterKit.configure({ link: { openOnClick: false, autolink: true, protocols: ["http", "https", "mailto"] } }),
    TableKit.configure({ table: { resizable: false } }),
    Image.configure({ allowBase64: true }),
    Citation,
    LiveBlock.configure({ refresh }),
    PageBreak,
    ...commentExtensions,
  ];
}

export function ReportEditor({ caseId, reportId }: { caseId: string; reportId: string }) {
  const [data, setData] = useState<Loaded | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState<string>("");
  const [conflict, setConflict] = useState<string | null>(null);
  const [showScope, setShowScope] = useState(false);
  const [panel, setPanel] = useState<"insert" | "revisions" | "comments" | "ai" | null>("insert");
  // AI-drafted text was inserted since the last saved revision: the next one is marked AI-assisted.
  const aiUsed = useRef(false);
  const [openComments, setOpenComments] = useState(0);
  const [commentDraft, setCommentDraft] = useState(0);
  const [finalising, setFinalising] = useState(false);
  const [viewing, setViewing] = useState<{ number: number; content: JNode } | null>(null);
  const [exporting, setExporting] = useState(false);
  const base = useRef(0);
  const dirty = useRef(false);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const scheduleRef = useRef<() => void>(() => {});
  // The document as the editor holds it right after loading: TipTap fills in default attributes
  // (table cells' colspan, …), which is not an edit. Compared until the first real change only.
  const baseline = useRef<string | null>(null);

  const load = useCallback(async () => {
    const res = await fetch(`/api/reports/studio/${reportId}`);
    const body = await res.json().catch(() => ({}));
    if (!res.ok) { setError(body.error ?? "Could not open the report."); return; }
    base.current = body.report.latestRevision;
    setData(body);
    setOpenComments(body.openComments ?? 0);
    // A locked report opens on its comments, not on inserting (which it can't).
    setPanel((p) => (body.readOnly && p === "insert" ? (body.openComments ? "comments" : null) : p));
    setShowScope(!!body.report.scope && body.report.latestRevision === 1);
    return body as Loaded;
  }, [reportId]);
  useEffect(() => { load(); }, [load]);

  const refresh: LiveRefresher = useCallback(async (a: LiveAttrs) => {
    const res = await fetch(`/api/reports/studio/${reportId}/live`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ kind: a.kind, params: a.params, title: a.title }) });
    if (!res.ok) { setStatus("Could not refresh the table."); return null; }
    return (await res.json()).attrs as LiveAttrs;
  }, [reportId]);

  const exts = useMemo(() => extensions(refresh), [refresh]);
  const editor = useEditor({
    extensions: exts,
    content: null,
    editable: false,
    immediatelyRender: false,
    // The editor keeps the callbacks it was created with: go through a ref to the latest one.
    onUpdate: ({ editor: ed }) => {
      if (baseline.current !== null) {
        if (JSON.stringify(ed.getJSON()) === baseline.current) return;
        baseline.current = null;
      }
      dirty.current = true; setStatus("Unsaved changes"); scheduleRef.current();
    },
  }, [exts]);

  // Load the content once both the report and the editor exist.
  const loadedFor = useRef<string | null>(null);
  useEffect(() => {
    if (!editor || !data || loadedFor.current === `${data.report.id}:${base.current}`) return;
    loadedFor.current = `${data.report.id}:${base.current}`;
    editor.commands.setContent((data.content as object) ?? { type: "doc", content: [] }, { emitUpdate: false });
    baseline.current = JSON.stringify(editor.getJSON());
    editor.setEditable(!data.readOnly && !conflict);
    setStatus(data.fromWorking ? `Unsaved edits from ${data.report.workingBy ?? "someone"} restored (autosaved ${data.report.workingAt ? new Date(data.report.workingAt).toLocaleString() : ""})` : `Revision ${data.report.latestRevision}`);
  }, [editor, data, conflict]);

  const autosave = useCallback(async () => {
    if (!editor || !dirty.current || conflict) return;
    const res = await fetch(`/api/reports/studio/${reportId}/working`, { method: "PUT", headers: { "content-type": "application/json" }, body: JSON.stringify({ content: editor.getJSON(), base: base.current }) });
    if (res.status === 409) { setConflict("Someone saved a newer revision of this report while you were editing. Your text is still here: copy what you need, then reload."); editor.setEditable(false); return; }
    if (!res.ok) { setStatus((await res.json().catch(() => ({}))).error ?? "Autosave failed"); return; }
    dirty.current = false;
    setStatus(`Autosaved ${new Date().toLocaleTimeString()} · based on revision ${base.current}`);
  }, [editor, reportId, conflict]);
  const autosaveRef = useRef(autosave);
  autosaveRef.current = autosave;
  function scheduleAutosave() {
    if (timer.current) clearTimeout(timer.current);
    timer.current = setTimeout(() => { autosaveRef.current(); }, 3000);
  }
  scheduleRef.current = scheduleAutosave;
  useEffect(() => {
    const warn = (e: BeforeUnloadEvent) => { if (dirty.current) { e.preventDefault(); } };
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, []);

  async function saveRevision(fixedComment?: string): Promise<boolean> {
    if (!editor) return false;
    const comment = fixedComment ?? prompt("Describe this revision (optional):", "") ?? null;
    if (comment === null) return false;
    const res = await fetch(`/api/reports/studio/${reportId}/revisions`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ content: editor.getJSON(), comment, base: base.current, aiAssisted: aiUsed.current }) });
    const body = await res.json().catch(() => ({}));
    if (res.status === 409) { setConflict("Someone saved a newer revision first. Copy your changes, then reload."); return false; }
    if (!res.ok) { setStatus(body.error ?? "Could not save."); return false; }
    dirty.current = false;
    aiUsed.current = false;
    base.current = body.revision.number;
    loadedFor.current = `${reportId}:${base.current}`;
    setStatus(`Saved revision ${body.revision.number}`);
    const fresh = await load();
    if (fresh) loadedFor.current = `${fresh.report.id}:${base.current}`;
    return true;
  }

  /** Before a review or finalisation: unsaved edits become a revision (those act on revisions). */
  async function saveFirst(comment: string): Promise<boolean> {
    if (!data) return false;
    if (dirty.current) await autosave();
    const fresh = await load();
    if (fresh?.fromWorking) return saveRevision(comment);
    return true;
  }

  async function newVersion() {
    if (!confirm("Start a new version? The report becomes a draft again; the final versions and their files in the Evidence Store stay as they are.")) return;
    const res = await fetch(`/api/reports/studio/${reportId}/new-version`, { method: "POST" });
    if (!res.ok) { alert((await res.json().catch(() => ({}))).error ?? "Could not start a new version."); return; }
    loadedFor.current = null; await load();
  }

  async function saveBeforeExport() {
    if (dirty.current) await autosave();
  }

  async function openRevision(n: number) {
    const res = await fetch(`/api/reports/studio/${reportId}/revisions/${n}`);
    if (res.ok) { const b = await res.json(); setViewing({ number: n, content: b.revision.content }); }
  }
  async function restore(n: number, content: JNode) {
    if (!confirm(`Restore revision ${n} as a new revision? The current text stays in the history.`)) return;
    const res = await fetch(`/api/reports/studio/${reportId}/revisions`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ content, comment: `Restored revision ${n}`, base: base.current }) });
    if (!res.ok) { alert((await res.json().catch(() => ({}))).error ?? "Could not restore."); return; }
    setViewing(null); dirty.current = false; loadedFor.current = null; await load();
  }

  if (error) return <div className="p-6 space-y-3"><Link href={`/cases/${caseId}/reports`} className="text-xs text-zinc-500 inline-flex items-center gap-1"><ArrowLeft className="h-3 w-3" /> Reports</Link><p className="text-sm text-red-400">{error}</p></div>;
  if (!data) return <div className="p-6 text-sm text-zinc-500 flex items-center gap-2"><Loader2 className="h-4 w-4 animate-spin" /> Opening the report…</div>;
  const ro = data.readOnly || !!conflict;

  return (
    <div className="p-4 lg:p-6 space-y-3">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <Link href={`/cases/${caseId}/reports`} className="text-xs text-zinc-500 hover:text-zinc-300 inline-flex items-center gap-1"><ArrowLeft className="h-3 w-3" /> CASE-{String(data.case.caseSeq).padStart(4, "0")} reports</Link>
          <h1 className="text-lg font-semibold text-zinc-100 mt-1 flex items-center gap-2"><FileText className="h-5 w-5 text-zinc-500" />
            <button disabled={ro} onClick={async () => { const t = prompt("Report title", data.report.title); if (t && t !== data.report.title) { await fetch(`/api/reports/studio/${reportId}`, { method: "PATCH", headers: { "content-type": "application/json" }, body: JSON.stringify({ title: t }) }); load(); } }} className="text-left hover:text-white">{data.report.title}</button>
          </h1>
          <p className="text-xs text-zinc-500">{data.report.templateName} · <span className={data.report.status === "final" ? "text-teal-300" : data.report.status === "in_review" ? "text-amber-300" : ""}>{STATUS_LABEL[data.report.status] ?? data.report.status}{data.report.status === "final" && data.finals[0] ? `, version ${data.finals[0].version}` : ""}</span> · {status}</p>
        </div>
        <div className="flex items-center gap-2">
          {COMMENTS_AVAILABLE && <button onClick={() => setPanel(panel === "comments" ? null : "comments")} className={`flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs hover:border-zinc-600 ${openComments ? "border-amber-800 text-amber-200" : "border-zinc-800 text-zinc-300"}`}><MessageSquare className="h-3.5 w-3.5" /> Comments{openComments ? ` (${openComments})` : ""}</button>}
          <button onClick={() => setPanel(panel === "revisions" ? null : "revisions")} className="flex items-center gap-1.5 rounded-md border border-zinc-800 px-2.5 py-1.5 text-xs text-zinc-300 hover:border-zinc-600"><History className="h-3.5 w-3.5" /> Revisions ({data.revisions.length})</button>
          {!ro && <button onClick={() => setPanel(panel === "ai" ? null : "ai")} className="flex items-center gap-1.5 rounded-md border border-violet-900 px-2.5 py-1.5 text-xs text-violet-200 hover:border-violet-700"><Sparkles className="h-3.5 w-3.5" /> Draft with AI</button>}
          {!ro && <button onClick={() => setPanel(panel === "insert" ? null : "insert")} className="flex items-center gap-1.5 rounded-md border border-zinc-800 px-2.5 py-1.5 text-xs text-zinc-300 hover:border-zinc-600"><Link2 className="h-3.5 w-3.5" /> Insert from the case</button>}
          <button onClick={() => setExporting(true)} className="flex items-center gap-1.5 rounded-md border border-zinc-800 px-2.5 py-1.5 text-xs text-zinc-300 hover:border-zinc-600"><Download className="h-3.5 w-3.5" /> Export</button>
          {!ro && <button onClick={() => saveRevision()} className="flex items-center gap-1.5 rounded-md bg-teal-600 px-3 py-1.5 text-xs text-white hover:bg-teal-500"><Save className="h-3.5 w-3.5" /> Save revision</button>}
          <ReviewSlot place="actions" reportId={reportId} status={data.report.status} latestRevision={data.report.latestRevision} review={data.review} caseClosed={data.case.closed} saveFirst={() => saveFirst("Before review")} onChanged={() => { loadedFor.current = null; load(); }} />
          {!conflict && !data.case.closed && data.report.status === "draft" && (
            <button onClick={() => setFinalising(true)} disabled={!data.canFinalise.allowed} title={data.canFinalise.allowed ? "Lock this report as final and store it in the Evidence Store" : data.canFinalise.reason}
              className="flex items-center gap-1.5 rounded-md border border-teal-700 px-2.5 py-1.5 text-xs text-teal-200 hover:bg-teal-950/40 disabled:opacity-40"><BadgeCheck className="h-3.5 w-3.5" /> Finalise</button>
          )}
          {!data.case.closed && data.report.status === "final" && (
            <button onClick={newVersion} className="flex items-center gap-1.5 rounded-md border border-zinc-800 px-2.5 py-1.5 text-xs text-zinc-300 hover:border-zinc-600"><GitBranch className="h-3.5 w-3.5" /> New version</button>
          )}
        </div>
      </div>

      {conflict && <div className="rounded-md border border-amber-700 bg-amber-950/30 px-3 py-2 text-xs text-amber-200 flex items-center gap-3">{conflict}<button onClick={() => { setConflict(null); dirty.current = false; loadedFor.current = null; load(); }} className="ml-auto rounded border border-amber-700 px-2 py-0.5">Reload</button></div>}
      {data.case.closed && <div className="rounded-md border border-zinc-800 bg-zinc-900/60 px-3 py-2 text-xs text-zinc-400">This case is closed: the report can be read and exported, not changed.</div>}
      <ReviewSlot place="banner" reportId={reportId} status={data.report.status} latestRevision={data.report.latestRevision} review={data.review} caseClosed={data.case.closed} saveFirst={() => saveFirst("Before review")} onChanged={() => { loadedFor.current = null; load(); }} />
      {data.report.status === "final" && data.finals[0] && <FinalBanner caseId={caseId} f={data.finals[0]} />}
      {data.lockedReason && data.report.status !== "final" && data.report.status !== "in_review" && <div className="rounded-md border border-zinc-800 bg-zinc-900/60 px-3 py-2 text-xs text-zinc-400">{data.lockedReason}</div>}

      {showScope && data.report.scope && (
        <section className="rounded-lg border border-zinc-800 bg-zinc-900/50 p-3 text-xs space-y-2">
          <div className="flex items-center justify-between"><p className="text-zinc-200 font-medium">What the first draft included, and why</p><button onClick={() => setShowScope(false)} className="text-zinc-500 hover:text-zinc-300"><X className="h-3.5 w-3.5" /></button></div>
          <div className="flex flex-wrap gap-1.5">
            {data.report.scope.included.map((i) => <span key={i.label} className="rounded bg-teal-950/60 px-2 py-0.5 text-teal-300">{i.label}: {i.count}</span>)}
            {data.report.scope.excluded.map((i) => <span key={i.label} title={i.reason} className="rounded bg-zinc-800 px-2 py-0.5 text-zinc-400">{i.label}: {i.count} left out</span>)}
          </div>
          <ul className="list-disc pl-5 text-zinc-400 space-y-0.5">{data.report.scope.rules.map((r) => <li key={r}>{r}</li>)}{data.report.scope.excluded.map((i) => <li key={i.label}>{i.label}: {i.reason}.</li>)}</ul>
        </section>
      )}

      <div className={`grid gap-4 ${panel ? "lg:grid-cols-[1fr_340px]" : ""}`}>
        <div className="min-w-0 space-y-2">
          {!ro && editor && <Toolbar editor={editor} onComment={COMMENTS_AVAILABLE ? () => { setPanel("comments"); setCommentDraft((n) => n + 1); } : undefined} />}
          {COMMENTS_AVAILABLE && ro && editor && !data.case.closed && data.report.status !== "final" && (
            <p className="text-xs text-zinc-500">Select text in the report to comment on it, then click <button onMouseDown={(e) => e.preventDefault()} onClick={() => { setPanel("comments"); setCommentDraft((n) => n + 1); }} className="text-amber-300 hover:text-amber-200">Comment</button>.</p>
          )}
          <div className={styles.paper}><EditorContent editor={editor} /></div>
        </div>
        {panel === "insert" && !ro && editor && <InsertPanel reportId={reportId} editor={editor} onClose={() => setPanel(null)} />}
        {panel === "ai" && !ro && editor && <AiPanel reportId={reportId} editor={editor} onClose={() => setPanel(null)} onUsed={() => { aiUsed.current = true; }} />}
        {panel === "comments" && editor && (
          <CommentsPanel reportId={reportId} editor={editor} canComment={!data.case.closed && data.report.status !== "final"} onClose={() => setPanel(null)} onCount={setOpenComments} startDraft={commentDraft} />
        )}
        {panel === "revisions" && (
          <aside className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-3 text-xs space-y-2 self-start">
            <div className="flex items-center justify-between"><p className="text-zinc-200 font-medium">Revisions</p><button onClick={() => setPanel(null)} className="text-zinc-500"><X className="h-3.5 w-3.5" /></button></div>
            <p className="text-zinc-500">Each saved revision is kept and can&apos;t be changed. Edits since the last one are autosaved, not a revision.</p>
            {data.finals.length > 0 && (
              <div className="space-y-1 rounded border border-teal-900/60 bg-teal-950/20 p-2">
                <p className="text-teal-200 font-medium">Final versions</p>
                {data.finals.map((f) => (
                  <div key={f.version} className="text-zinc-400">
                    <span className="text-zinc-200">Version {f.version}</span> · revision {f.revision} · {new Date(f.finalizedAt).toLocaleDateString()} · {f.finalizedBy ?? ""}{f.approvedBy ? `, approved by ${f.approvedBy}` : ""}
                    {f.folderId && <Link href={`/cases/${caseId}/evidence?folder=${f.folderId}`} className="block text-teal-300 hover:text-teal-200">Files in the Evidence Store</Link>}
                  </div>
                ))}
              </div>
            )}
            <ul className="divide-y divide-zinc-800">
              {data.revisions.map((r) => (
                <li key={r.number} className="py-1.5">
                  <button onClick={() => openRevision(r.number)} className="text-left w-full hover:text-white text-zinc-300">
                    <span className="font-medium">Revision {r.number}</span>{r.number === data.report.latestRevision ? " (latest)" : ""}{r.aiAssisted ? " · AI-assisted" : ""}
                    <span className="block text-zinc-500">{new Date(r.createdAt).toLocaleString()} · {r.createdBy ?? ""}</span>
                    {r.comment && <span className="block text-zinc-400">{r.comment}</span>}
                  </button>
                </li>
              ))}
            </ul>
          </aside>
        )}
      </div>
      {finalising && <FinaliseDialog reportId={reportId} data={data} hasEdits={dirty.current || data.fromWorking} saveFirst={() => saveFirst("Final")} onClose={() => setFinalising(false)} onDone={() => { setFinalising(false); loadedFor.current = null; load(); }} />}
      {exporting && <ExportDialog reportId={reportId} caseId={caseId} revisions={data.revisions.map((r) => r.number)} beforeExport={saveBeforeExport} onClose={() => setExporting(false)} />}
      {viewing && <RevisionViewer viewing={viewing} canRestore={!ro && viewing.number !== data.report.latestRevision} onRestore={restore} onClose={() => setViewing(null)} />}
    </div>
  );
}

function Toolbar({ editor, onComment }: { editor: Editor; onComment?: () => void }) {
  const b = (title: string, icon: React.ReactNode, run: () => void, active = false) => (
    <button type="button" title={title} onMouseDown={(e) => e.preventDefault()} onClick={run}
      className={`rounded p-1.5 ${active ? "bg-zinc-700 text-white" : "text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100"}`}>{icon}</button>
  );
  const c = () => editor.chain().focus();
  const inTable = editor.isActive("table");
  async function addImage() {
    const input = document.createElement("input");
    input.type = "file"; input.accept = "image/png,image/jpeg"; // what every export format can show
    input.onchange = () => {
      const f = input.files?.[0];
      if (!f) return;
      if (f.size > 3 * 1024 * 1024) { alert("Images up to 3 MB: reduce it first."); return; }
      if (!/^image\/(png|jpeg)$/.test(f.type)) { alert("PNG or JPEG images only: every export format can show those."); return; }
      const r = new FileReader();
      r.onload = () => c().setImage({ src: String(r.result), alt: f.name }).run();
      r.readAsDataURL(f);
    };
    input.click();
  }
  return (
    <div className="flex flex-wrap items-center gap-0.5 rounded-md border border-zinc-800 bg-zinc-900 px-1.5 py-1 sticky top-0 z-10">
      {b("Undo", <Undo2 className="h-4 w-4" />, () => c().undo().run())}
      {b("Redo", <Redo2 className="h-4 w-4" />, () => c().redo().run())}
      <span className="mx-1 h-5 w-px bg-zinc-800" />
      {b("Heading 1", <Heading1 className="h-4 w-4" />, () => c().toggleHeading({ level: 1 }).run(), editor.isActive("heading", { level: 1 }))}
      {b("Heading 2", <Heading2 className="h-4 w-4" />, () => c().toggleHeading({ level: 2 }).run(), editor.isActive("heading", { level: 2 }))}
      {b("Heading 3", <Heading3 className="h-4 w-4" />, () => c().toggleHeading({ level: 3 }).run(), editor.isActive("heading", { level: 3 }))}
      <span className="mx-1 h-5 w-px bg-zinc-800" />
      {b("Bold", <Bold className="h-4 w-4" />, () => c().toggleBold().run(), editor.isActive("bold"))}
      {b("Italic", <Italic className="h-4 w-4" />, () => c().toggleItalic().run(), editor.isActive("italic"))}
      {b("Underline", <Underline className="h-4 w-4" />, () => c().toggleUnderline().run(), editor.isActive("underline"))}
      {b("Strikethrough", <Strikethrough className="h-4 w-4" />, () => c().toggleStrike().run(), editor.isActive("strike"))}
      {b("Monospace (paths, hashes, commands)", <Code className="h-4 w-4" />, () => c().toggleCode().run(), editor.isActive("code"))}
      {b("Link", <Link2 className="h-4 w-4" />, () => { const href = prompt("Link address (https://…)", editor.getAttributes("link").href ?? ""); if (href === null) return; if (!href) c().unsetLink().run(); else c().setLink({ href }).run(); }, editor.isActive("link"))}
      <span className="mx-1 h-5 w-px bg-zinc-800" />
      {b("Bulleted list", <List className="h-4 w-4" />, () => c().toggleBulletList().run(), editor.isActive("bulletList"))}
      {b("Numbered list", <ListOrdered className="h-4 w-4" />, () => c().toggleOrderedList().run(), editor.isActive("orderedList"))}
      {b("Quote", <Quote className="h-4 w-4" />, () => c().toggleBlockquote().run(), editor.isActive("blockquote"))}
      {b("Horizontal line", <Minus className="h-4 w-4" />, () => c().setHorizontalRule().run())}
      {b("Page break", <Scissors className="h-4 w-4" />, () => c().insertContent({ type: "pageBreak" }).run())}
      {b("Image", <ImageIcon className="h-4 w-4" />, addImage)}
      {b("Table", <Table2 className="h-4 w-4" />, () => c().insertTable({ rows: 3, cols: 3, withHeaderRow: true }).run())}
      {onComment && <span className="mx-1 h-5 w-px bg-zinc-800" />}
      {onComment && b("Comment on the selected text", <MessageSquarePlus className="h-4 w-4" />, onComment)}
      {inTable && (
        <span className="flex items-center gap-1 ml-1 text-[11px] text-zinc-400">
          <button onClick={() => c().addRowAfter().run()} className="rounded px-1.5 py-0.5 hover:bg-zinc-800">+ row</button>
          <button onClick={() => c().addColumnAfter().run()} className="rounded px-1.5 py-0.5 hover:bg-zinc-800">+ column</button>
          <button onClick={() => c().deleteRow().run()} className="rounded px-1.5 py-0.5 hover:bg-zinc-800">− row</button>
          <button onClick={() => c().deleteColumn().run()} className="rounded px-1.5 py-0.5 hover:bg-zinc-800">− column</button>
          <button onClick={() => c().toggleHeaderRow().run()} className="rounded px-1.5 py-0.5 hover:bg-zinc-800">header</button>
          <button onClick={() => c().deleteTable().run()} className="rounded px-1.5 py-0.5 text-red-400 hover:bg-zinc-800">delete table</button>
        </span>
      )}
    </div>
  );
}

const SOURCE_TABS: { kind: string; label: string }[] = [
  { kind: "evidence", label: "Evidence" }, { kind: "finding", label: "Findings" }, { kind: "timeline", label: "Timeline" }, { kind: "ioc", label: "IOCs" }, { kind: "analysis", label: "Analyses" },
];
const TABLE_KINDS: LiveKind[] = ["findings", "findingSummary", "timeline", "iocs", "evidence", "analyses", "custody"];

function InsertPanel({ reportId, editor, onClose }: { reportId: string; editor: Editor; onClose: () => void }) {
  const [tab, setTab] = useState("evidence");
  const [q, setQ] = useState("");
  const [items, setItems] = useState<(CitationAttrs & { sub: string })[] | null>(null);
  const [total, setTotal] = useState(0);
  const [busy, setBusy] = useState<string | null>(null);
  useEffect(() => {
    setItems(null);
    const t = setTimeout(async () => {
      const res = await fetch(`/api/reports/studio/${reportId}/sources?kind=${tab}&q=${encodeURIComponent(q)}`);
      const b = await res.json().catch(() => ({ items: [] }));
      setItems(b.items ?? []); setTotal(b.total ?? 0);
    }, 200);
    return () => clearTimeout(t);
  }, [reportId, tab, q]);
  async function insertTable(kind: LiveKind) {
    setBusy(kind);
    const params = kind === "findings" ? { minRank: 3, group: true, limit: 200 } : kind === "timeline" ? { minRank: 3, limit: 200 } : {};
    const res = await fetch(`/api/reports/studio/${reportId}/live`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ kind, params }) });
    setBusy(null);
    if (res.ok) editor.chain().focus().insertContent({ type: "liveBlock", attrs: (await res.json()).attrs }).run();
  }
  return (
    <aside className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-3 text-xs space-y-3 self-start lg:sticky lg:top-4 max-h-[85vh] overflow-auto">
      <div className="flex items-center justify-between"><p className="text-zinc-200 font-medium">Insert from the case</p><button onClick={onClose} className="text-zinc-500"><X className="h-3.5 w-3.5" /></button></div>
      <div>
        <p className="text-zinc-400 mb-1">Tables of case data <span className="text-zinc-600">(refreshable)</span></p>
        <div className="flex flex-wrap gap-1.5">
          {TABLE_KINDS.map((k) => (
            <button key={k} disabled={!!busy} onClick={() => insertTable(k)} className="rounded border border-zinc-700 px-2 py-1 text-zinc-300 hover:border-teal-600 disabled:opacity-50">
              {busy === k ? <Loader2 className="inline h-3 w-3 animate-spin" /> : null} {LIVE_TITLES[k]}
            </button>
          ))}
        </div>
      </div>
      <div className="space-y-2">
        <p className="text-zinc-400">Cite <span className="text-zinc-600">(at the cursor; listed in &ldquo;Evidence cited&rdquo; with hashes and custody)</span></p>
        <div className="flex flex-wrap gap-1">
          {SOURCE_TABS.map((t) => <button key={t.kind} onClick={() => setTab(t.kind)} className={`rounded px-2 py-0.5 ${tab === t.kind ? "bg-zinc-700 text-white" : "text-zinc-400 hover:text-zinc-200"}`}>{t.label}</button>)}
        </div>
        <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search" className="w-full rounded border border-zinc-800 bg-zinc-950 px-2 py-1 text-zinc-200" />
        {items === null ? <Loader2 className="h-3.5 w-3.5 animate-spin text-zinc-500" /> : items.length === 0 ? <p className="text-zinc-500">Nothing here.</p> : (
          <ul className="divide-y divide-zinc-800">
            {items.map((i) => (
              <li key={`${i.kind}:${i.id}`} className="py-1.5 flex items-start gap-2">
                <div className="min-w-0 flex-1"><p className="text-zinc-200 break-all">{i.label}</p><p className="text-zinc-500 break-all">{i.sub}</p></div>
                <button onClick={() => editor.chain().focus().insertContent([{ type: "citation", attrs: { kind: i.kind, id: i.id, label: i.label, detail: i.detail ?? null, href: i.href ?? null } }, { type: "text", text: " " }]).run()}
                  className="shrink-0 rounded border border-zinc-700 px-2 py-0.5 text-teal-300 hover:border-teal-600">Cite</button>
              </li>
            ))}
          </ul>
        )}
        {items && total > items.length && <p className="text-zinc-600">{total - items.length} more: refine the search.</p>}
      </div>
    </aside>
  );
}

function RevisionViewer({ viewing, canRestore, onRestore, onClose }: { viewing: { number: number; content: JNode }; canRestore: boolean; onRestore: (n: number, c: JNode) => void; onClose: () => void }) {
  const exts = useMemo(() => extensions(), []);
  const ed = useEditor({ extensions: exts, content: viewing.content as object, editable: false, immediatelyRender: false }, [viewing.number]);
  return (
    <div className="fixed inset-0 z-50 bg-black/70 p-6 overflow-auto">
      <div className="mx-auto max-w-4xl space-y-3">
        <div className="flex items-center justify-between text-sm text-zinc-200">
          <span>Revision {viewing.number} (read-only)</span>
          <span className="flex gap-2">
            {canRestore && <button onClick={() => onRestore(viewing.number, viewing.content)} className="rounded-md bg-teal-600 px-3 py-1 text-xs text-white">Restore as new revision</button>}
            <button onClick={onClose} className="rounded-md border border-zinc-700 px-3 py-1 text-xs">Close</button>
          </span>
        </div>
        <div className={styles.paper}><EditorContent editor={ed} /></div>
      </div>
    </div>
  );
}

function FinalBanner({ caseId, f }: { caseId: string; f: Final }) {
  return (
    <div className="rounded-md border border-teal-900/70 bg-teal-950/20 px-3 py-2 text-xs text-zinc-300 space-y-1">
      <p className="flex items-center gap-1.5 text-teal-200"><BadgeCheck className="h-3.5 w-3.5" /> Final, version {f.version} (revision {f.revision}): finalised {new Date(f.finalizedAt).toLocaleString()} by {f.finalizedBy ?? "?"}{f.approvedBy ? `, approved by ${f.approvedBy}` : ""}. It can be read and exported, not changed: start a new version to change it.</p>
      <p className="text-zinc-400">Stored in the Evidence Store:{" "}
        {f.files.map((x, i) => (
          <span key={x.sha256}>{i ? ", " : ""}{x.itemId ? <Link href={`/cases/${caseId}/evidence?folder=${f.folderId ?? ""}&item=${x.itemId}`} className="text-teal-300 hover:text-teal-200">{x.name ?? x.format}</Link> : x.format}<span className="font-mono text-zinc-500" title={x.sha256}> (SHA-256 {x.sha256.slice(0, 12)}…)</span></span>
        ))}
      </p>
    </div>
  );
}

function FinaliseDialog({ reportId, data, hasEdits, saveFirst, onClose, onDone }: {
  reportId: string; data: Loaded; hasEdits: boolean; saveFirst: () => Promise<boolean>; onClose: () => void; onDone: () => void;
}) {
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const version = (data.finals[0]?.version ?? 0) + 1;
  const revision = data.report.latestRevision + (hasEdits ? 1 : 0);
  async function go() {
    setBusy(true); setError(null);
    if (!(await saveFirst())) { setBusy(false); setError("Could not save your edits as a revision."); return; }
    const res = await fetch(`/api/reports/studio/${reportId}/finalise`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ note: note.trim() || undefined }) });
    const b = await res.json().catch(() => ({}));
    setBusy(false);
    if (!res.ok) { setError(b.error ?? "Finalising failed."); return; }
    onDone();
  }
  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center bg-black/60 p-4" role="dialog" aria-label="Finalise the report">
      <div className="mt-16 w-full max-w-lg rounded-lg border border-zinc-800 bg-zinc-950 p-4 space-y-3 text-xs text-zinc-300">
        <div className="flex items-center justify-between"><p className="text-sm font-semibold text-zinc-100">Finalise the report</p><button onClick={onClose} title="Close" className="text-zinc-500"><X className="h-4 w-4" /></button></div>
        <ul className="list-disc pl-5 space-y-1">
          {hasEdits && <li className="text-amber-200">Your edits since revision {data.report.latestRevision} are saved as revision {revision} first.</li>}
          <li>Revision {revision} becomes <strong className="text-zinc-100">version {version}</strong>, final: it can be read and exported, not changed. To change it later, start a new version.</li>
          <li>Its PDF and Word files are generated without the DRAFT marking, with your organization&apos;s default letterhead if it has one, and stored in the case&apos;s Evidence Store under <span className="font-mono">Reports/{data.report.title}/Version {version}</span>, hashed, with a chain of custody.</li>
          <li>Tables of case data keep the rows they show now: they are not refreshed.</li>
          <li>Each evidence item the report cites gets a &ldquo;cited in a final report&rdquo; entry in its chain of custody.</li>
        </ul>
        {data.openComments > 0 && <p className="text-amber-300">{data.openComments} comment{data.openComments === 1 ? " is" : "s are"} still open.</p>}
        <label className="block space-y-1"><span className="text-zinc-400">Note (optional, kept with the final version)</span>
          <input value={note} onChange={(e) => setNote(e.target.value)} placeholder="e.g. Sent to the client 2026-12-20" className="w-full rounded border border-zinc-800 bg-zinc-900 px-2 py-1 text-zinc-200" /></label>
        {error && <p className="text-red-400">{error}</p>}
        <div className="flex gap-2">
          <button onClick={go} disabled={busy} className="flex items-center gap-1.5 rounded-md bg-teal-600 px-3 py-1.5 text-white hover:bg-teal-500 disabled:opacity-50">{busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <BadgeCheck className="h-3.5 w-3.5" />} Finalise version {version}</button>
          <button onClick={onClose} className="rounded-md border border-zinc-800 px-3 py-1.5 text-zinc-400">Cancel</button>
        </div>
      </div>
    </div>
  );
}
