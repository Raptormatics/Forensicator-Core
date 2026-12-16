"use client";
/** A case's Report Studio reports, and starting a new one from a template. */
import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { ArrowLeft, FileText, Loader2, Plus, Trash2 } from "lucide-react";

type Row = { id: string; title: string; template: string; status: string; latestRevision: number; updatedAt: string; createdBy: string | null; workingAt: string | null };
type Tpl = { id: string; group: "report" | "document"; name: string; description: string };

export default function CaseReportsPage() {
  const { id: caseId } = useParams<{ id: string }>();
  const router = useRouter();
  const [rows, setRows] = useState<Row[] | null>(null);
  const [closed, setClosed] = useState(false);
  const [kase, setKase] = useState<{ caseSeq: number; title: string } | null>(null);
  const [templates, setTemplates] = useState<Tpl[]>([]);
  const [creating, setCreating] = useState(false);
  const [tpl, setTpl] = useState("incident");
  const [title, setTitle] = useState("");
  const [language, setLanguage] = useState("en");
  const [languages, setLanguages] = useState<{ id: string; name: string }[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    const res = await fetch(`/api/cases/${caseId}/reports`);
    const b = await res.json().catch(() => ({}));
    if (!res.ok) { setError(b.error ?? "Could not load the reports."); return; }
    setRows(b.reports); setClosed(b.closed);
  }, [caseId]);
  useEffect(() => {
    load();
    fetch("/api/reports/studio/templates").then((r) => r.json()).then((b) => { setTemplates(b.templates ?? []); setLanguages(b.languages ?? []); });
    fetch(`/api/cases/${caseId}`).then((r) => r.json()).then((b) => setKase(b.case ?? null)).catch(() => {});
  }, [load, caseId]);

  async function create() {
    setBusy(true); setError(null);
    const res = await fetch(`/api/cases/${caseId}/reports`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ template: tpl, title: title.trim() || undefined, language }) });
    const b = await res.json().catch(() => ({}));
    setBusy(false);
    if (!res.ok) { setError(b.error ?? "Could not start the report."); return; }
    router.push(`/cases/${caseId}/reports/${b.report.id}`);
  }
  async function remove(r: Row) {
    if (!confirm(`Delete the report "${r.title}" and all its revisions?`)) return;
    const res = await fetch(`/api/reports/studio/${r.id}`, { method: "DELETE" });
    if (!res.ok) alert((await res.json().catch(() => ({}))).error ?? "Could not delete it.");
    load();
  }

  return (
    <div className="p-6 space-y-5 max-w-5xl">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <Link href={`/cases/${caseId}`} className="text-xs text-zinc-500 hover:text-zinc-300 inline-flex items-center gap-1"><ArrowLeft className="h-3 w-3" /> {kase ? `CASE-${String(kase.caseSeq).padStart(4, "0")} ${kase.title}` : "Case"}</Link>
          <h1 className="text-lg font-semibold text-zinc-100 mt-1 flex items-center gap-2"><FileText className="h-5 w-5 text-zinc-500" /> Reports</h1>
          <p className="text-xs text-zinc-500 mt-0.5">Written reports for this case: start from a template built from the case&apos;s data, edit, cite evidence, and export.</p>
        </div>
        {!closed && !creating && <button onClick={() => setCreating(true)} className="flex items-center gap-1.5 rounded-md bg-teal-600 px-3 py-1.5 text-xs text-white hover:bg-teal-500"><Plus className="h-3.5 w-3.5" /> New report</button>}
      </div>
      {error && <p className="text-xs text-red-400">{error}</p>}
      {creating && (
        <section className="rounded-lg border border-zinc-800 bg-zinc-900/50 p-4 space-y-3">
          <p className="text-sm text-zinc-200">New report</p>
          <div className="grid gap-2 sm:grid-cols-2">
            {templates.map((t) => (
              <button key={t.id} onClick={() => setTpl(t.id)} className={`text-left rounded-md border p-3 ${tpl === t.id ? "border-teal-600 bg-teal-950/30" : "border-zinc-800 hover:border-zinc-600"}`}>
                <p className="text-sm text-zinc-100">{t.name}</p><p className="text-xs text-zinc-500 mt-0.5">{t.description}</p>
              </button>
            ))}
          </div>
          <div className="flex gap-2">
            <select value={language} onChange={(e) => setLanguage(e.target.value)} aria-label="Language" className="rounded border border-zinc-800 bg-zinc-950 px-2 py-1.5 text-sm text-zinc-200">
              {languages.map((l) => <option key={l.id} value={l.id}>{l.name}</option>)}
            </select>
            <input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Title (optional)" className="flex-1 rounded border border-zinc-800 bg-zinc-950 px-2 py-1.5 text-sm text-zinc-200" />
          </div>
          <div className="flex gap-2">
            <button disabled={busy} onClick={create} className="flex items-center gap-1.5 rounded-md bg-teal-600 px-3 py-1.5 text-xs text-white hover:bg-teal-500 disabled:opacity-50">{busy && <Loader2 className="h-3.5 w-3.5 animate-spin" />} Create the first draft</button>
            <button onClick={() => setCreating(false)} className="rounded-md border border-zinc-800 px-3 py-1.5 text-xs text-zinc-400">Cancel</button>
          </div>
        </section>
      )}
      <div className="rounded-lg border border-zinc-800 overflow-hidden">
        <table className="w-full text-xs">
          <thead className="bg-zinc-900/60 text-zinc-500"><tr><th className="px-3 py-2 text-left font-normal">Title</th><th className="px-3 py-2 text-left font-normal">Template</th><th className="px-3 py-2 text-left font-normal">Status</th><th className="px-3 py-2 text-left font-normal">Revision</th><th className="px-3 py-2 text-left font-normal">Updated</th><th /></tr></thead>
          <tbody className="divide-y divide-zinc-900">
            {rows === null && <tr><td colSpan={6} className="px-3 py-6 text-center text-zinc-500"><Loader2 className="inline h-4 w-4 animate-spin" /></td></tr>}
            {rows?.length === 0 && <tr><td colSpan={6} className="px-3 py-8 text-center text-zinc-500">No reports yet.</td></tr>}
            {rows?.map((r) => (
              <tr key={r.id} className="hover:bg-zinc-900/60">
                <td className="px-3 py-2"><Link href={`/cases/${caseId}/reports/${r.id}`} className="text-zinc-200 hover:text-white">{r.title}</Link></td>
                <td className="px-3 py-2 text-zinc-400">{templates.find((t) => t.id === r.template)?.name ?? r.template}</td>
                <td className="px-3 py-2 text-zinc-400">{({ final: "Final", in_review: "In review", finalising: "Being finalised" } as Record<string, string>)[r.status] ?? "Draft"}</td>
                <td className="px-3 py-2 text-zinc-400">{r.latestRevision}{r.workingAt ? " + unsaved edits" : ""}</td>
                <td className="px-3 py-2 text-zinc-500">{new Date(r.updatedAt).toLocaleString()}{r.createdBy ? ` · ${r.createdBy}` : ""}</td>
                <td className="px-3 py-2 text-right">
                  <a href={`/api/reports/studio/${r.id}/export?format=pdf`} className="text-zinc-400 hover:text-zinc-100 mr-3">PDF</a>
                  {!closed && r.status === "draft" && <button onClick={() => remove(r)} title="Delete" className="text-zinc-500 hover:text-red-400"><Trash2 className="inline h-3.5 w-3.5" /></button>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
