"use client";
/**
 * Exporting a report: format, version, letterhead (Enterprise), masking rules with the masked
 * preview the analyst must review, and the record of earlier exports.
 */
import { useCallback, useEffect, useState } from "react";
import { AlertTriangle, Download, Eye, Loader2, Plus, Trash2, X } from "lucide-react";

type Format = "pdf" | "docx" | "html" | "md";
const FORMATS: { id: Format; label: string; hint: string }[] = [
  { id: "pdf", label: "PDF", hint: "For reading and printing" },
  { id: "docx", label: "Word", hint: "To edit or restyle in Word" },
  { id: "html", label: "HTML", hint: "One file, for e-mail or a portal" },
  { id: "md", label: "Markdown", hint: "For tickets and wikis" },
];
type Rule = { id: string; find: string; replace: string; kind: "literal" | "regex"; caseSensitive: boolean; scope: "case" | "organization" };
type Letterhead = { id: string; name: string; isDefault: boolean; hasDocx: boolean; hasLogo: boolean };
type Preview = { html: string; counts: { id: string; find: string; replace: string; count: number }[]; total: number; token: string };
type ExportRow = { id: string; format: Format; revision: number; fromWorking: boolean; sha256: string; sizeBytes: number; createdAt: string; createdBy: string | null; letterhead: boolean; masked: { rules: number; replacements: number } | null };

const fmtSize = (n: number) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);

export function ExportDialog({ reportId, caseId, revisions, beforeExport, onClose }: {
  reportId: string; caseId: string; revisions: number[];
  /** Save pending edits first, so "what's open" is what is exported. */
  beforeExport: () => Promise<void>;
  onClose: () => void;
}) {
  const [format, setFormat] = useState<Format>("pdf");
  const [revision, setRevision] = useState<string>("working");
  const [letterheads, setLetterheads] = useState<{ available: boolean; list: Letterhead[] }>({ available: false, list: [] });
  const [letterhead, setLetterhead] = useState("none");
  const [rules, setRules] = useState<Rule[]>([]);
  const [canManageOrg, setCanManageOrg] = useState(false);
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [adding, setAdding] = useState(false);
  const [draft, setDraft] = useState({ find: "", replace: "", kind: "literal" as "literal" | "regex", caseSensitive: false, scope: "case" as "case" | "organization" });
  const [preview, setPreview] = useState<Preview | null>(null);
  const [reviewed, setReviewed] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [exportsList, setExportsList] = useState<ExportRow[] | null>(null);

  const loadRules = useCallback(async () => {
    const b = await fetch(`/api/reports/studio/mask-rules?caseId=${caseId}`).then((r) => r.json()).catch(() => ({}));
    setRules(b.rules ?? []); setCanManageOrg(!!b.canManageOrg);
  }, [caseId]);
  const loadExports = useCallback(async () => {
    const b = await fetch(`/api/reports/studio/${reportId}/exports`).then((r) => r.json()).catch(() => ({}));
    setExportsList(b.exports ?? []);
  }, [reportId]);
  useEffect(() => {
    loadRules(); loadExports();
    fetch(`/api/reports/studio/${reportId}/letterheads`).then((r) => r.json()).then((b) => {
      const list: Letterhead[] = b.letterheads ?? [];
      setLetterheads({ available: !!b.available, list });
      const def = list.find((l) => l.isDefault);
      if (def) setLetterhead(def.id);
    }).catch(() => {});
  }, [reportId, loadRules, loadExports]);

  // Any change to what would be exported invalidates the preview.
  useEffect(() => { setPreview(null); setReviewed(false); }, [picked, revision, rules]);

  const masking = picked.size > 0;

  async function addRule() {
    setError(null);
    const res = await fetch("/api/reports/studio/mask-rules", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ ...draft, caseId }) });
    const b = await res.json().catch(() => ({}));
    if (!res.ok) { setError(b.error ?? "Could not add the rule."); return; }
    setDraft({ ...draft, find: "", replace: "" }); setAdding(false);
    await loadRules();
    setPicked((p) => new Set([...p, b.rule.id]));
  }
  async function deleteRule(r: Rule) {
    if (!confirm(`Delete the masking rule "${r.find}" → "${r.replace}"${r.scope === "organization" ? " for the whole organization" : ""}?`)) return;
    const res = await fetch(`/api/reports/studio/mask-rules/${r.id}`, { method: "DELETE" });
    if (!res.ok) { setError((await res.json().catch(() => ({}))).error ?? "Could not delete the rule."); return; }
    setPicked((p) => { const n = new Set(p); n.delete(r.id); return n; });
    loadRules();
  }

  async function runPreview() {
    setBusy("preview"); setError(null);
    await beforeExport();
    const res = await fetch(`/api/reports/studio/${reportId}/export/preview`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ revision, rules: [...picked], letterhead }) });
    const b = await res.json().catch(() => ({}));
    setBusy(null);
    if (!res.ok) { setError(b.error ?? "Could not build the preview."); return; }
    setPreview(b); setReviewed(false);
  }

  async function runExport() {
    setBusy("export"); setError(null);
    if (!masking) await beforeExport();
    const q = new URLSearchParams({ format, revision, letterhead });
    if (masking && preview) { q.set("rules", [...picked].join(",")); q.set("token", preview.token); }
    const res = await fetch(`/api/reports/studio/${reportId}/export?${q}`);
    if (!res.ok) { setBusy(null); setError((await res.json().catch(() => ({}))).error ?? "The export failed."); if (res.status === 409) { setPreview(null); setReviewed(false); } return; }
    const blob = await res.blob();
    const name = /filename="([^"]+)"/.exec(res.headers.get("content-disposition") ?? "")?.[1] ?? `report.${format}`;
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a"); a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
    setBusy(null);
    loadExports();
  }

  const canExport = !busy && (!masking || (preview && reviewed));

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center bg-black/60 p-4 overflow-y-auto" role="dialog" aria-label="Export the report">
      <div className={`w-full ${preview ? "max-w-6xl" : "max-w-2xl"} rounded-lg border border-zinc-800 bg-zinc-950 p-4 space-y-4 text-xs`}>
        <div className="flex items-center justify-between">
          <p className="text-sm font-semibold text-zinc-100">Export the report</p>
          <button onClick={onClose} title="Close" className="text-zinc-500 hover:text-zinc-200"><X className="h-4 w-4" /></button>
        </div>

        <div className={preview ? "grid gap-4 lg:grid-cols-[22rem_1fr]" : "space-y-4"}>
          <div className="space-y-4">
            <section className="space-y-1.5">
              <p className="text-zinc-400">Format</p>
              <div className="grid grid-cols-2 gap-1.5">
                {FORMATS.map((f) => (
                  <button key={f.id} onClick={() => setFormat(f.id)} className={`text-left rounded-md border px-2.5 py-1.5 ${format === f.id ? "border-teal-600 bg-teal-950/30" : "border-zinc-800 hover:border-zinc-600"}`}>
                    <span className="text-zinc-100">{f.label}</span><span className="block text-zinc-500">{f.hint}</span>
                  </button>
                ))}
              </div>
            </section>

            <section className="grid grid-cols-2 gap-2">
              <label className="space-y-1"><span className="text-zinc-400">Version</span>
                <select value={revision} onChange={(e) => setRevision(e.target.value)} className="w-full rounded border border-zinc-800 bg-zinc-900 px-2 py-1 text-zinc-200">
                  <option value="working">What is open in the editor</option>
                  {[...revisions].sort((a, b) => b - a).map((n) => <option key={n} value={String(n)}>Revision {n}</option>)}
                </select>
              </label>
              {letterheads.available && (
                <label className="space-y-1"><span className="text-zinc-400">Letterhead</span>
                  <select value={letterhead} onChange={(e) => setLetterhead(e.target.value)} className="w-full rounded border border-zinc-800 bg-zinc-900 px-2 py-1 text-zinc-200">
                    <option value="none">None (built-in layout)</option>
                    {letterheads.list.map((l) => <option key={l.id} value={l.id}>{l.name}{l.isDefault ? " (default)" : ""}</option>)}
                  </select>
                  {letterhead !== "none" && format !== "docx" && !letterheads.list.find((l) => l.id === letterhead)?.hasLogo && <span className="block text-zinc-500">This letterhead has no logo: PDF and HTML use only its footer line.</span>}
                  {letterhead !== "none" && format === "docx" && !letterheads.list.find((l) => l.id === letterhead)?.hasDocx && <span className="block text-zinc-500">This letterhead has no Word file: the built-in Word layout is used, with its logo.</span>}
                </label>
              )}
            </section>

            <section className="space-y-1.5">
              <div className="flex items-center justify-between">
                <p className="text-zinc-400">Masking <span className="text-zinc-600">(applied to the export only; the report is not changed)</span></p>
                {!adding && <button onClick={() => setAdding(true)} className="flex items-center gap-1 text-teal-300 hover:text-teal-200"><Plus className="h-3 w-3" /> Rule</button>}
              </div>
              {rules.length === 0 && !adding && <p className="text-zinc-500">No masking rules. Add one to replace names, addresses, hosts or any text in the export.</p>}
              <ul className="divide-y divide-zinc-900 rounded border border-zinc-800">
                {rules.map((r) => (
                  <li key={r.id} className="flex items-center gap-2 px-2 py-1.5">
                    <input type="checkbox" checked={picked.has(r.id)} aria-label={`Apply ${r.find}`} onChange={(e) => setPicked((p) => { const n = new Set(p); if (e.target.checked) n.add(r.id); else n.delete(r.id); return n; })} className="accent-teal-500" />
                    <span className="min-w-0 flex-1 break-all"><span className="font-mono text-zinc-200">{r.find}</span> <span className="text-zinc-500">→</span> <span className="font-mono text-amber-200">{r.replace || "(removed)"}</span>
                      <span className="block text-zinc-600">{r.kind === "regex" ? "regular expression" : "text"}{r.caseSensitive ? ", case-sensitive" : ""} · {r.scope === "case" ? "this case" : "organization"}</span></span>
                    {(r.scope === "case" || canManageOrg) && <button onClick={() => deleteRule(r)} title="Delete the rule" className="text-zinc-600 hover:text-red-400"><Trash2 className="h-3.5 w-3.5" /></button>}
                  </li>
                ))}
              </ul>
              {adding && (
                <div className="space-y-1.5 rounded border border-zinc-800 p-2">
                  <div className="grid grid-cols-2 gap-1.5">
                    <input autoFocus value={draft.find} onChange={(e) => setDraft({ ...draft, find: e.target.value })} placeholder={draft.kind === "regex" ? "Pattern, e.g. \\b10\\.0\\.\\d+\\.\\d+\\b" : "Text to mask, e.g. j.smith@corp.com"} className="rounded border border-zinc-800 bg-zinc-900 px-2 py-1 font-mono text-zinc-200" />
                    <input value={draft.replace} onChange={(e) => setDraft({ ...draft, replace: e.target.value })} placeholder="Replace with, e.g. User A" className="rounded border border-zinc-800 bg-zinc-900 px-2 py-1 font-mono text-zinc-200" />
                  </div>
                  <div className="flex flex-wrap items-center gap-3 text-zinc-400">
                    <select value={draft.kind} onChange={(e) => setDraft({ ...draft, kind: e.target.value as "literal" | "regex" })} className="rounded border border-zinc-800 bg-zinc-900 px-1.5 py-0.5"><option value="literal">Text</option><option value="regex">Regular expression</option></select>
                    <label className="flex items-center gap-1"><input type="checkbox" checked={draft.caseSensitive} onChange={(e) => setDraft({ ...draft, caseSensitive: e.target.checked })} className="accent-teal-500" /> Case-sensitive</label>
                    <select value={draft.scope} onChange={(e) => setDraft({ ...draft, scope: e.target.value as "case" | "organization" })} className="rounded border border-zinc-800 bg-zinc-900 px-1.5 py-0.5">
                      <option value="case">For this case</option>{canManageOrg && <option value="organization">For every case</option>}
                    </select>
                    <span className="flex-1" />
                    <button onClick={addRule} className="rounded bg-teal-600 px-2 py-0.5 text-white hover:bg-teal-500">Add</button>
                    <button onClick={() => setAdding(false)} className="text-zinc-500">Cancel</button>
                  </div>
                </div>
              )}
            </section>

            {preview && (
              <section className="space-y-1.5 rounded border border-amber-800/60 bg-amber-950/20 p-2">
                <p className="text-amber-200">{preview.total} replacement{preview.total === 1 ? "" : "s"}, highlighted in the preview</p>
                <ul className="space-y-0.5">
                  {preview.counts.map((c) => (
                    <li key={c.id} className={c.count ? "text-zinc-300" : "text-amber-300 flex items-center gap-1"}>
                      {!c.count && <AlertTriangle className="h-3 w-3 shrink-0" />}
                      <span className="font-mono break-all">{c.find}</span> → {c.replace || "(removed)"}: {c.count ? `${c.count} replaced` : "not found"}
                    </li>
                  ))}
                </ul>
                <p className="text-zinc-500">Text split by formatting (part bold, for example) is not matched: read the preview for anything left unmasked.</p>
                <label className="flex items-center gap-2 pt-1 text-zinc-100"><input type="checkbox" checked={reviewed} onChange={(e) => setReviewed(e.target.checked)} className="accent-teal-500" /> I reviewed the masked preview</label>
              </section>
            )}

            {error && <p className="text-red-400">{error}</p>}
            <div className="flex flex-wrap gap-2">
              {masking && (
                <button onClick={runPreview} disabled={!!busy} className="flex items-center gap-1.5 rounded-md border border-zinc-700 px-3 py-1.5 text-zinc-200 hover:border-zinc-500 disabled:opacity-50">
                  {busy === "preview" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Eye className="h-3.5 w-3.5" />} {preview ? "Preview again" : "Preview the masked report"}
                </button>
              )}
              <button onClick={runExport} disabled={!canExport} className="flex items-center gap-1.5 rounded-md bg-teal-600 px-3 py-1.5 text-white hover:bg-teal-500 disabled:opacity-50">
                {busy === "export" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Download className="h-3.5 w-3.5" />} Export {FORMATS.find((f) => f.id === format)?.label}{masking ? " (masked)" : ""}
              </button>
            </div>
            {masking && !preview && <p className="text-zinc-500">A masked export needs a reviewed preview.</p>}

            <section className="space-y-1">
              <p className="text-zinc-400">Earlier exports</p>
              {exportsList === null ? <Loader2 className="h-3.5 w-3.5 animate-spin text-zinc-500" /> : exportsList.length === 0 ? <p className="text-zinc-600">None yet.</p> : (
                <ul className="max-h-48 overflow-y-auto divide-y divide-zinc-900">
                  {exportsList.map((e) => (
                    <li key={e.id} className="py-1">
                      <span className="text-zinc-200">{FORMATS.find((f) => f.id === e.format)?.label ?? e.format}</span>
                      <span className="text-zinc-500"> · revision {e.revision}{e.fromWorking ? " + edits" : ""}{e.masked ? ` · masked (${e.masked.replacements})` : ""}{e.letterhead ? " · letterhead" : ""} · {fmtSize(e.sizeBytes)}</span>
                      <span className="block text-zinc-600">{new Date(e.createdAt).toLocaleString()}{e.createdBy ? ` · ${e.createdBy}` : ""} · <span className="font-mono" title={e.sha256}>SHA-256 {e.sha256.slice(0, 16)}…</span></span>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          </div>

          {preview && (
            <iframe title="Masked preview" sandbox="" srcDoc={preview.html} className="h-[75vh] w-full rounded border border-zinc-800 bg-white" />
          )}
        </div>
      </div>
    </div>
  );
}
