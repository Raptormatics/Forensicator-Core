"use client";
/** Case page panel: the case's Evidence Store at a glance, with a link to open it. */
import { useEffect, useState } from "react";
import Link from "next/link";
import { ArrowRight, HardDrive } from "lucide-react";
import { formatBytes } from "@/lib/evidence/client-upload";

type Summary = { caseTotals: { items: number; bytes: string }; folders: unknown[]; uploads: unknown[] };

export function CaseEvidenceSection({ caseId }: { caseId: string }) {
  const [s, setS] = useState<Summary | null>(null);
  useEffect(() => {
    fetch(`/api/cases/${caseId}/evidence`).then((r) => (r.ok ? r.json() : null)).then(setS).catch(() => setS(null));
  }, [caseId]);

  return (
    <div>
      <div className="flex items-center justify-between mb-2">
        <h2 className="text-sm font-semibold text-zinc-300 flex items-center gap-2"><HardDrive className="h-4 w-4 text-zinc-500" /> Evidence Store</h2>
        <Link href={`/cases/${caseId}/evidence`} className="flex items-center gap-1 text-xs text-teal-400 hover:text-teal-300">Open <ArrowRight className="h-3.5 w-3.5" /></Link>
      </div>
      <p className="text-xs text-zinc-500">
        {s
          ? s.caseTotals.items
            ? `${s.caseTotals.items} item${s.caseTotals.items === 1 ? "" : "s"}, ${formatBytes(s.caseTotals.bytes)}${s.uploads.length ? ` · ${s.uploads.length} unfinished upload(s)` : ""}.`
            : "No evidence yet."
          : "…"}{" "}
        Disk and memory images, captures, collections and any other file, hashed on arrival with a chain-of-custody log.
      </p>
    </div>
  );
}
