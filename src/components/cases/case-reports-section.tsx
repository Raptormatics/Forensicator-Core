"use client";
/** Case page panel: the case's Report Studio reports, with a link to them. */
import { useEffect, useState } from "react";
import Link from "next/link";
import { ArrowRight, FileText } from "lucide-react";

type R = { id: string; title: string; status: string; latestRevision: number; updatedAt: string };

export function CaseReportsSection({ caseId }: { caseId: string }) {
  const [rows, setRows] = useState<R[] | null>(null);
  useEffect(() => {
    fetch(`/api/cases/${caseId}/reports`).then((r) => (r.ok ? r.json() : null)).then((b) => setRows(b?.reports ?? [])).catch(() => setRows([]));
  }, [caseId]);
  return (
    <div>
      <div className="flex items-center justify-between mb-2">
        <h2 className="text-sm font-semibold text-zinc-300 flex items-center gap-2"><FileText className="h-4 w-4 text-zinc-500" /> Reports</h2>
        <Link href={`/cases/${caseId}/reports`} className="flex items-center gap-1 text-xs text-teal-400 hover:text-teal-300">Open <ArrowRight className="h-3.5 w-3.5" /></Link>
      </div>
      {rows === null ? <p className="text-xs text-zinc-500">…</p> : rows.length === 0 ? (
        <p className="text-xs text-zinc-500">No reports yet. Write one in the Report Studio, starting from a template built from the case&apos;s data.</p>
      ) : (
        <ul className="text-xs space-y-1">
          {rows.slice(0, 5).map((r) => (
            <li key={r.id}><Link href={`/cases/${caseId}/reports/${r.id}`} className="text-zinc-300 hover:text-white">{r.title}</Link> <span className="text-zinc-500">· {({ final: "Final", in_review: "In review", finalising: "Being finalised" } as Record<string, string>)[r.status] ?? `Draft, revision ${r.latestRevision}`} · {new Date(r.updatedAt).toLocaleDateString()}</span></li>
          ))}
        </ul>
      )}
    </div>
  );
}
