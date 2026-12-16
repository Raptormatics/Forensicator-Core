"use client";
/** Report Studio reports of every case, for the Reports page. */
import { useEffect, useState } from "react";
import Link from "next/link";
import { FileText, Loader2 } from "lucide-react";
import { CaseBadge } from "@/components/cases/case-badge";

type R = { id: string; caseId: string; title: string; templateName: string; status: string; latestRevision: number; updatedAt: string; createdBy: string | null;
  case: { id: string; caseSeq: number; title: string; status: string; archivedAt: string | null } };

export function StudioReportsList() {
  const [rows, setRows] = useState<R[] | null>(null);
  useEffect(() => { fetch("/api/reports/studio").then((r) => r.json()).then((b) => setRows(b.reports ?? [])).catch(() => setRows([])); }, []);
  return (
    <section className="space-y-2">
      <h2 className="text-sm font-semibold text-zinc-300 flex items-center gap-2"><FileText className="h-4 w-4 text-zinc-500" /> Written reports</h2>
      <p className="text-xs text-zinc-500">Reports written in the Report Studio. Start one with New report, or from a case&apos;s Reports panel.</p>
      <div className="rounded-lg border border-zinc-800 overflow-hidden">
        <table className="w-full text-xs">
          <thead className="bg-zinc-900/60 text-zinc-500"><tr><th className="px-3 py-2 text-left font-normal">Title</th><th className="px-3 py-2 text-left font-normal">Case</th><th className="px-3 py-2 text-left font-normal">Template</th><th className="px-3 py-2 text-left font-normal">Status</th><th className="px-3 py-2 text-left font-normal">Updated</th><th /></tr></thead>
          <tbody className="divide-y divide-zinc-900">
            {rows === null && <tr><td colSpan={6} className="px-3 py-6 text-center text-zinc-500"><Loader2 className="inline h-4 w-4 animate-spin" /></td></tr>}
            {rows?.length === 0 && <tr><td colSpan={6} className="px-3 py-6 text-center text-zinc-500">No written reports yet.</td></tr>}
            {rows?.map((r) => (
              <tr key={r.id} className="hover:bg-zinc-900/60">
                <td className="px-3 py-2"><Link href={`/cases/${r.caseId}/reports/${r.id}`} className="text-zinc-200 hover:text-white">{r.title}</Link></td>
                <td className="px-3 py-2"><CaseBadge kase={r.case} showTitle /></td>
                <td className="px-3 py-2 text-zinc-400">{r.templateName}</td>
                <td className="px-3 py-2 text-zinc-400">{({ final: "Final", in_review: "In review", finalising: "Being finalised" } as Record<string, string>)[r.status] ?? `Draft, revision ${r.latestRevision}`}</td>
                <td className="px-3 py-2 text-zinc-500">{new Date(r.updatedAt).toLocaleString()}{r.createdBy ? ` · ${r.createdBy}` : ""}</td>
                <td className="px-3 py-2 text-right"><a href={`/api/reports/studio/${r.id}/export?format=pdf`} className="text-zinc-400 hover:text-zinc-100">PDF</a></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
