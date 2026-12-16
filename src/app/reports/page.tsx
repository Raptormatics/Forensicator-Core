"use client";
/** Reporting: the Report Studio reports of every case. Data exports live under /reports/exports. */
import Link from "next/link";
import { Plus } from "lucide-react";
import { StudioReportsList } from "@/components/report-studio/studio-reports-list";

export default function ReportsPage() {
  return (
    <div className="p-6 max-w-5xl mx-auto">
      <div className="flex flex-wrap items-start justify-between gap-3 mb-6">
        <div>
          <h1 className="text-2xl font-bold text-zinc-100">Reports</h1>
          <p className="text-sm text-zinc-500 mt-0.5">Written reports across your cases: drafts, revisions and exports</p>
        </div>
        <Link href="/reports/new" className="flex items-center gap-1.5 rounded-md bg-teal-600 px-3 py-1.5 text-xs text-white hover:bg-teal-500">
          <Plus className="h-3.5 w-3.5" /> New report
        </Link>
      </div>
      <StudioReportsList />
    </div>
  );
}
