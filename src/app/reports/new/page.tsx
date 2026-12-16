"use client";
/** Reporting → New Report: pick a case and a template, and open the first draft in the editor. */
import { Suspense, useEffect, useMemo, useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { Loader2 } from "lucide-react";
import { formatCaseNumber } from "@/lib/cases/case-number";

type Tpl = { id: string; group: "report" | "document"; name: string; description: string };
type Case = { id: string; caseSeq: number; title: string; status: string };

function NewReport() {
  const router = useRouter();
  const params = useSearchParams();
  const [cases, setCases] = useState<Case[] | null>(null);
  const [templates, setTemplates] = useState<Tpl[]>([]);
  const [caseId, setCaseId] = useState(params.get("case") ?? "");
  const [filter, setFilter] = useState("");
  const [tpl, setTpl] = useState(params.get("template") ?? "incident");
  const [title, setTitle] = useState("");
  const [language, setLanguage] = useState("en");
  const [languages, setLanguages] = useState<{ id: string; name: string }[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetch("/api/cases").then((r) => r.json()).then((b) => setCases(((b.cases ?? []) as Case[]).filter((c) => c.status !== "closed"))).catch(() => setCases([]));
    fetch("/api/reports/studio/templates").then((r) => r.json()).then((b) => { setTemplates(b.templates ?? []); setLanguages(b.languages ?? []); });
  }, []);

  const shown = useMemo(() => {
    const q = filter.trim().toLowerCase();
    return (cases ?? []).filter((c) => !q || c.title.toLowerCase().includes(q) || formatCaseNumber(c.caseSeq).toLowerCase().includes(q));
  }, [cases, filter]);

  async function create() {
    if (!caseId) { setError("Choose a case."); return; }
    setBusy(true); setError(null);
    const res = await fetch(`/api/cases/${caseId}/reports`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ template: tpl, title: title.trim() || undefined, language }) });
    const b = await res.json().catch(() => ({}));
    if (!res.ok) { setBusy(false); setError(b.error ?? "Could not start the report."); return; }
    router.push(`/cases/${caseId}/reports/${b.report.id}`);
  }

  return (
    <div className="p-6 max-w-4xl mx-auto space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-zinc-100">New Report</h1>
        <p className="text-sm text-zinc-500 mt-0.5">Choose the case and a template. The first draft is built from the case&apos;s data and opens in the editor.</p>
      </div>

      <section className="space-y-2">
        <h2 className="text-sm font-semibold text-zinc-300">1. Case</h2>
        <input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter by case number or title" className="w-full rounded border border-zinc-800 bg-zinc-950 px-2 py-1.5 text-sm text-zinc-200" />
        <div className="max-h-64 overflow-y-auto rounded-lg border border-zinc-800 divide-y divide-zinc-900">
          {cases === null && <p className="px-3 py-4 text-center text-zinc-500"><Loader2 className="inline h-4 w-4 animate-spin" /></p>}
          {cases?.length === 0 && <p className="px-3 py-4 text-center text-xs text-zinc-500">No open cases. Closed cases can&apos;t get new reports: reopen one first.</p>}
          {shown.map((c) => (
            <label key={c.id} className={`flex items-center gap-3 px-3 py-2 text-sm cursor-pointer ${caseId === c.id ? "bg-teal-950/30" : "hover:bg-zinc-900/60"}`}>
              <input type="radio" name="case" checked={caseId === c.id} onChange={() => setCaseId(c.id)} className="accent-teal-500" />
              <span className="font-mono text-xs text-zinc-500">{formatCaseNumber(c.caseSeq)}</span>
              <span className="text-zinc-200">{c.title}</span>
              <span className="ml-auto text-xs text-zinc-500">{c.status.replace(/_/g, " ")}</span>
            </label>
          ))}
        </div>
      </section>

      <section className="space-y-2">
        <h2 className="text-sm font-semibold text-zinc-300">2. Template</h2>
        {(["report", "document"] as const).map((g) => (
          <div key={g} className="space-y-1.5">
            <p className="text-xs text-zinc-500">{g === "report" ? "Reports" : "Documents"}</p>
            <div className="grid gap-2 sm:grid-cols-2">
              {templates.filter((t) => t.group === g).map((t) => (
                <button key={t.id} onClick={() => setTpl(t.id)} className={`text-left rounded-md border p-3 ${tpl === t.id ? "border-teal-600 bg-teal-950/30" : "border-zinc-800 hover:border-zinc-600"}`}>
                  <p className="text-sm text-zinc-100">{t.name}</p><p className="text-xs text-zinc-500 mt-0.5">{t.description}</p>
                </button>
              ))}
            </div>
          </div>
        ))}
      </section>

      <section className="space-y-2">
        <h2 className="text-sm font-semibold text-zinc-300">3. Language and title</h2>
        <select value={language} onChange={(e) => setLanguage(e.target.value)} aria-label="Language" className="rounded border border-zinc-800 bg-zinc-950 px-2 py-1.5 text-sm text-zinc-200">
          {languages.map((l) => <option key={l.id} value={l.id}>{l.name}</option>)}
        </select>
        <p className="text-xs text-zinc-500">The language of the headings, guidance and tables the template writes, and of what exports add. Case data stays as recorded.</p>
        <input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Optional: the template names it after the case" className="w-full rounded border border-zinc-800 bg-zinc-950 px-2 py-1.5 text-sm text-zinc-200" />
      </section>

      {error && <p className="text-xs text-red-400">{error}</p>}
      <button disabled={busy || !caseId} onClick={create} className="flex items-center gap-1.5 rounded-md bg-teal-600 px-3 py-1.5 text-sm text-white hover:bg-teal-500 disabled:opacity-50">
        {busy && <Loader2 className="h-4 w-4 animate-spin" />} Create the first draft
      </button>
    </div>
  );
}

export default function NewReportPage() {
  return <Suspense><NewReport /></Suspense>;
}
