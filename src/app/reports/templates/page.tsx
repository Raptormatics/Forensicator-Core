"use client";
/** Reporting → Templates: what each built-in template puts in a first draft. */
import { useEffect, useState } from "react";
import Link from "next/link";
import { LayoutTemplate, Loader2 } from "lucide-react";

type Tpl = { id: string; group: "report" | "document"; name: string; description: string; outline: string[] };

export default function ReportTemplatesPage() {
  const [templates, setTemplates] = useState<Tpl[] | null>(null);
  useEffect(() => { fetch("/api/reports/studio/templates").then((r) => r.json()).then((b) => setTemplates(b.templates ?? [])).catch(() => setTemplates([])); }, []);
  return (
    <div className="p-6 max-w-5xl mx-auto">
      <div className="mb-6">
        <h1 className="text-2xl font-bold text-zinc-100">Report Templates</h1>
        <p className="text-sm text-zinc-500 mt-0.5">
          A template builds the first draft from the case&apos;s data: findings, timeline, indicators and evidence as live tables,
          with placeholders for the parts only an analyst can write. Everything in the draft can be edited.
        </p>
      </div>
      {templates === null ? (
        <div className="py-16 text-center text-zinc-600"><Loader2 className="inline h-5 w-5 animate-spin" /></div>
      ) : (
        <div className="space-y-6">{(["report", "document"] as const).map((g) => (
        <section key={g} className="space-y-2">
        <h2 className="text-sm font-semibold text-zinc-300">{g === "report" ? "Reports" : "Documents"}</h2>
        <div className="grid gap-3 sm:grid-cols-2">
          {templates.filter((t) => t.group === g).map((t) => (
            <section key={t.id} className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-4 flex flex-col">
              <h2 className="text-sm font-semibold text-zinc-100 flex items-center gap-2"><LayoutTemplate className="h-4 w-4 text-zinc-500" /> {t.name}</h2>
              <p className="text-xs text-zinc-400 mt-1">{t.description}</p>
              <ol className="mt-3 space-y-0.5 text-xs text-zinc-500 flex-1">
                {t.outline.map((s) => <li key={s}>{s}</li>)}
              </ol>
              <Link href={`/reports/new?template=${t.id}`} className="mt-3 self-start rounded-md border border-zinc-700 px-2.5 py-1 text-xs text-zinc-300 hover:bg-zinc-800">Use this template</Link>
            </section>
          ))}
        </div>
        </section>
        ))}</div>
      )}
    </div>
  );
}
