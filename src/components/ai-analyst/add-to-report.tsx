"use client";
/** Puts an answer in one of the case's draft reports, or a new one, as a section with citations. */
import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { FileText, Loader2 } from "lucide-react";

type Report = { id: string; title: string; status: string };
const NEW = "new";

async function json<T>(res: Response): Promise<T> {
  const b = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error((b as { error?: string }).error ?? `Request failed (${res.status})`);
  return b as T;
}

export function AddToReport({ messageId, caseId, question, onClose }: { messageId: string; caseId: string; question: string; onClose: () => void }) {
  const [reports, setReports] = useState<Report[] | null>(null);
  const [target, setTarget] = useState("");
  const [title, setTitle] = useState(() => question.replace(/\s+/g, " ").trim().slice(0, 100));
  const [working, setWorking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<{ id: string; revision: number; cited: number } | null>(null);

  const panel = useRef<HTMLDivElement>(null);
  useEffect(() => { panel.current?.scrollIntoView({ block: "nearest", behavior: "smooth" }); }, []);

  useEffect(() => {
    fetch(`/api/cases/${caseId}/reports`).then((r) => json<{ reports: Report[] }>(r))
      .then((b) => { const drafts = b.reports.filter((r) => r.status === "draft"); setReports(drafts); setTarget(drafts[0]?.id ?? NEW); })
      .catch((e) => { setError(e.message); setReports([]); setTarget(NEW); });
  }, [caseId]);

  async function add() {
    setBusy(true); setError(null);
    const headers = { "content-type": "application/json" };
    try {
      let id = target;
      if (target === NEW) {
        id = (await json<{ report: Report }>(await fetch(`/api/cases/${caseId}/reports`, { method: "POST", headers, body: JSON.stringify({ template: "blank" }) }))).report.id;
        // Kept if the next request fails: trying again must not start another report.
        setReports((p) => [{ id, title: "New report", status: "draft" }, ...(p ?? [])]); setTarget(id);
      }
      const r = await json<{ reportId: string; revision: number; cited: number }>(await fetch(`/api/ai-analyst/messages/${messageId}/save`, { method: "POST", headers, body: JSON.stringify({ as: "report", reportId: id, title, working }) }));
      setDone({ id: r.reportId, revision: r.revision, cited: r.cited });
    } catch (e) { setError((e as Error).message); }
    setBusy(false);
  }

  if (done) {
    return (
      <p className="mt-2 text-[11px] text-teal-300">
        Added to the report as revision {done.revision}, with {done.cited} citation{done.cited === 1 ? "" : "s"}. <Link href={`/cases/${caseId}/reports/${done.id}`} className="underline">Open the report</Link> and check the text against the evidence.
      </p>
    );
  }
  const field = "rounded border border-zinc-800 bg-zinc-950 px-2 py-1.5 text-xs text-zinc-200 focus:border-teal-600 focus:outline-none";
  return (
    <div ref={panel} className="mt-2 scroll-mb-4 rounded border border-zinc-800 bg-zinc-950/60 p-3 space-y-2 text-xs">
      <p className="text-zinc-300">Add this answer to a report, as a section at the end:</p>
      <div className="flex flex-wrap gap-2">
        <select value={target} onChange={(e) => setTarget(e.target.value)} disabled={!reports} aria-label="Report" className={`${field} max-w-xs`}>
          {!reports && <option value="">Loading reports…</option>}
          {reports?.map((r) => <option key={r.id} value={r.id}>{r.title}</option>)}
          <option value={NEW}>New blank report</option>
        </select>
        <input value={title} onChange={(e) => setTitle(e.target.value)} maxLength={160} aria-label="Section heading" placeholder="Section heading" className={`${field} flex-1 min-w-48`} />
      </div>
      <label className="flex items-center gap-2 text-zinc-400"><input type="checkbox" checked={working} onChange={(e) => setWorking(e.target.checked)} /> Include the answer&apos;s gaps and next steps</label>
      {error && <p className="text-red-300">{error}</p>}
      <div className="flex gap-2">
        <button onClick={add} disabled={busy || !target || !title.trim()} className="inline-flex items-center gap-1.5 rounded-md bg-teal-600 px-2.5 py-1 text-white hover:bg-teal-500 disabled:opacity-40">{busy ? <Loader2 className="h-3 w-3 animate-spin" /> : <FileText className="h-3 w-3" />} Add to report</button>
        <button onClick={onClose} className="rounded-md border border-zinc-800 px-2.5 py-1 text-zinc-400 hover:text-zinc-200">Close</button>
      </div>
    </div>
  );
}
