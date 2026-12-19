"use client";
/** Case page panel: the case's AI Analyst conversations, with a link to ask about the case. */
import { useEffect, useState } from "react";
import Link from "next/link";
import { ArrowRight, Sparkles } from "lucide-react";

type C = { id: string; caseId: string; title: string; questions: number; updatedAt: string };

export function CaseAiAnalystSection({ caseId }: { caseId: string }) {
  const [rows, setRows] = useState<C[] | null>(null);
  useEffect(() => {
    fetch(`/api/ai-analyst/cases/${caseId}/conversations`).then((r) => (r.ok ? r.json() : null)).then((b) => setRows(b?.conversations ?? [])).catch(() => setRows([]));
  }, [caseId]);
  const base = `/intelligence/ai-analyst?case=${caseId}`;
  return (
    <div>
      <div className="flex items-center justify-between mb-2">
        <h2 className="text-sm font-semibold text-zinc-300 flex items-center gap-2"><Sparkles className="h-4 w-4 text-zinc-500" /> AI Analyst</h2>
        <Link href={base} className="flex items-center gap-1 text-xs text-teal-400 hover:text-teal-300">Ask about this case <ArrowRight className="h-3.5 w-3.5" /></Link>
      </div>
      {rows === null ? <p className="text-xs text-zinc-500">…</p> : rows.length === 0 ? (
        <p className="text-xs text-zinc-500">No questions asked yet. Ask the AI about this case&apos;s findings, logs, memory, network and host data; answers cite the records they rest on.</p>
      ) : (
        <ul className="text-xs space-y-1">
          {rows.slice(0, 5).map((c) => (
            <li key={c.id} className="truncate"><Link href={`/intelligence/ai-analyst?case=${c.caseId}&c=${c.id}`} className="text-zinc-300 hover:text-white">{c.title}</Link> <span className="text-zinc-500">· {c.questions} question{c.questions === 1 ? "" : "s"} · {new Date(c.updatedAt).toLocaleDateString()}</span></li>
          ))}
        </ul>
      )}
    </div>
  );
}
