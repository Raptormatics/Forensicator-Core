"use client";
/** A case's running evidence jobs (copies, hashing, collecting, verifying), polled while any
 *  run, and the ones that failed recently. Calls onFinished when a job ends. */
import { useCallback, useEffect, useRef, useState } from "react";
import { AlertTriangle, CheckCircle2, Loader2, X } from "lucide-react";

export type EvidenceJob = {
  id: string; kind: string; status: string; label: string; itemId: string | null; error: string | null;
  totalBytes: string; doneBytes: string; resultItemIds: string[]; createdAt: string; finishedAt: string | null; progressText: string | null;
};

export function EvidenceJobs({ caseId, refreshKey, onFinished }: { caseId: string; refreshKey?: number; onFinished?: () => void }) {
  const [active, setActive] = useState<EvidenceJob[]>([]);
  const [recent, setRecent] = useState<EvidenceJob[]>([]);
  const [dismissed, setDismissed] = useState<Set<string>>(new Set());
  const [shownSince] = useState(() => Date.now());
  const activeIds = useRef<string>("");

  const load = useCallback(async () => {
    const res = await fetch(`/api/cases/${caseId}/evidence/jobs`);
    if (!res.ok) return;
    const body = await res.json();
    setActive(body.active);
    setRecent(body.recent);
    const ids = body.active.map((j: EvidenceJob) => j.id).join(",");
    if (activeIds.current && ids !== activeIds.current) onFinished?.();
    activeIds.current = ids;
  }, [caseId, onFinished]);

  useEffect(() => { load(); }, [load, refreshKey]);
  useEffect(() => {
    if (active.length === 0) return;
    const t = setInterval(load, 2500);
    return () => clearInterval(t);
  }, [active.length, load]);

  // Finished while this page was open (or failed in the last hour), not yet dismissed.
  const finished = recent.filter((j) => !dismissed.has(j.id) && j.finishedAt &&
    (new Date(j.finishedAt).getTime() > shownSince - 5000 || (j.status === "failed" && Date.now() - new Date(j.finishedAt).getTime() < 3600_000)));
  if (active.length === 0 && finished.length === 0) return null;

  return (
    <section className="rounded-lg border border-zinc-800 bg-zinc-900/40">
      <div className="px-4 py-2 border-b border-zinc-800 text-xs text-zinc-400">Background work</div>
      <ul className="divide-y divide-zinc-800">
        {active.map((j) => {
          const total = Number(j.totalBytes), done = Number(j.doneBytes);
          const pct = total > 0 ? Math.min(100, Math.round((done / total) * 100)) : null;
          return (
            <li key={j.id} className="px-4 py-2 text-xs">
              <div className="flex items-center gap-2 text-zinc-300">
                <Loader2 className="h-3.5 w-3.5 animate-spin text-teal-400" />
                <span className="truncate">{j.label}</span>
                <span className="ml-auto text-zinc-500">{j.status === "queued" ? "Waiting" : j.progressText ?? "Working"}</span>
              </div>
              {pct !== null && j.status === "running" && (
                <div className="mt-1 h-1 rounded bg-zinc-800"><div className="h-1 rounded bg-teal-500" style={{ width: `${pct}%` }} /></div>
              )}
            </li>
          );
        })}
        {finished.map((j) => (
          <li key={j.id} className="px-4 py-2 text-xs flex items-start gap-2">
            {j.status === "done" ? <CheckCircle2 className="h-3.5 w-3.5 text-teal-400 mt-0.5" /> : <AlertTriangle className="h-3.5 w-3.5 text-red-400 mt-0.5" />}
            <div className="min-w-0">
              <p className="text-zinc-300 truncate">{j.label}{j.status === "done" && j.resultItemIds.length > 1 ? ` — ${j.resultItemIds.length} files` : ""}</p>
              {j.error && <p className="text-red-400 break-words">{j.error}</p>}
            </div>
            <button onClick={() => setDismissed((s) => new Set(s).add(j.id))} className="ml-auto text-zinc-600 hover:text-zinc-300"><X className="h-3.5 w-3.5" /></button>
          </li>
        ))}
      </ul>
    </section>
  );
}
