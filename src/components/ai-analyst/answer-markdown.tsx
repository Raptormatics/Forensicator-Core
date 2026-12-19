"use client";
/**
 * Renders an AI Analyst answer: the small Markdown subset the prompt asks for (headings, bullets,
 * numbered lists, tables, **bold**, `code`) with [L3]-style citations as chips that open the cited
 * record. No HTML from the model is ever rendered: everything is React text.
 */
import Link from "next/link";
import type { ReactNode } from "react";

export type Citation = { kind: string; id: string; label: string; detail: string | null; href: string | null; caseRef?: string };

const KIND_LABEL: Record<string, string> = {
  shared_value: "In several cases", finding: "Finding", timeline: "Timeline event", ioc: "Indicator", note: "Case note", log_event: "Log event",
  ram_process: "RAM process", ram_connection: "RAM connection", pcap_conversation: "PCAP conversation", pcap_dns: "DNS query",
  host_autorun: "Autorun", host_prefetch: "Prefetch", host_amcache: "Amcache", host_shimcache: "Shimcache", host_bam: "BAM",
};
export const kindLabel = (k: string) => KIND_LABEL[k] ?? k.replace(/^host_/, "").replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase());

function Cite({ id, c }: { id: string; c: Citation | undefined }) {
  const cls = "mx-0.5 inline-flex items-center rounded border px-1 py-px font-mono text-[10px] leading-none align-[1px]";
  if (!c) return <span className={`${cls} border-zinc-800 text-zinc-600`}>{id}</span>;
  const title = `${c.caseRef ? `${c.caseRef} · ` : ""}${kindLabel(c.kind)}: ${c.label}${c.detail ? `\n${c.detail}` : ""}`;
  return c.href
    ? <Link href={c.href} target="_blank" title={title} className={`${cls} border-teal-800 bg-teal-950/40 text-teal-300 hover:border-teal-500`}>{id}</Link>
    : <span title={title} className={`${cls} border-zinc-700 bg-zinc-900 text-zinc-300`}>{id}</span>;
}

function inline(text: string, cites: Record<string, Citation>, key: string): ReactNode[] {
  const out: ReactNode[] = [];
  const parts = text.split(/(\*\*[^*]+\*\*|`[^`]+`|\[[A-Z]\d{1,4}(?:\s*,\s*[A-Z]\d{1,4})*\])/g);
  parts.forEach((p, i) => {
    if (!p) return;
    const k = `${key}-${i}`;
    if (/^\*\*[^*]+\*\*$/.test(p)) out.push(<strong key={k} className="font-semibold text-zinc-100">{inline(p.slice(2, -2), cites, k)}</strong>);
    else if (/^`[^`]+`$/.test(p)) out.push(<code key={k} className="rounded bg-zinc-800/80 px-1 py-px font-mono text-[0.85em] text-zinc-200 break-all">{p.slice(1, -1)}</code>);
    else if (/^\[[A-Z]\d/.test(p)) p.slice(1, -1).split(/\s*,\s*/).forEach((id) => out.push(<Cite key={`${k}-${id}`} id={id} c={cites[id]} />));
    else out.push(p);
  });
  return out;
}

const isRow = (l: string) => /^\|.*\|\s*$/.test(l.trim());
const cells = (l: string) => l.trim().replace(/^\||\|$/g, "").split("|").map((c) => c.trim());

export function AnswerMarkdown({ text, citations }: { text: string; citations: Record<string, Citation> }) {
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  const blocks: ReactNode[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    const t = line.trim();
    const k = `b${i}`;
    if (!t) { i++; continue; }
    const h = /^(#{1,4})\s+(.*)$/.exec(t);
    if (h) {
      const lvl = h[1].length;
      blocks.push(<p key={k} className={lvl <= 2 ? "mt-4 mb-1.5 text-sm font-semibold text-zinc-100" : "mt-3 mb-1 text-[13px] font-semibold text-zinc-200"}>{inline(h[2].replace(/\*\*/g, ""), citations, k)}</p>);
      i++; continue;
    }
    if (isRow(t)) {
      const rows: string[][] = [];
      while (i < lines.length && isRow(lines[i])) { if (!/^\|?\s*:?-{2,}/.test(lines[i].trim().replace(/^\|/, ""))) rows.push(cells(lines[i])); i++; }
      const [head, ...body] = rows;
      blocks.push(
        <div key={k} className="my-2 overflow-x-auto rounded border border-zinc-800">
          <table className="w-full text-xs">
            <thead className="bg-zinc-900/70 text-zinc-400"><tr>{head?.map((c, j) => <th key={j} className="px-2 py-1.5 text-left font-medium">{inline(c, citations, `${k}h${j}`)}</th>)}</tr></thead>
            <tbody className="divide-y divide-zinc-900">{body.map((r, ri) => <tr key={ri}>{r.map((c, j) => <td key={j} className="px-2 py-1.5 align-top text-zinc-300">{inline(c, citations, `${k}r${ri}c${j}`)}</td>)}</tr>)}</tbody>
          </table>
        </div>,
      );
      continue;
    }
    const bullet = /^([-*•]|\d+[.)])\s+/;
    if (bullet.test(t)) {
      const ordered = /^\d/.test(t);
      const items: { text: string; sub: boolean }[] = [];
      while (i < lines.length && bullet.test(lines[i].trim())) {
        items.push({ text: lines[i].trim().replace(bullet, ""), sub: /^\s{2,}/.test(lines[i]) });
        i++;
      }
      const Tag = ordered ? "ol" : "ul";
      blocks.push(
        <Tag key={k} className={`my-1.5 space-y-1 pl-5 ${ordered ? "list-decimal" : "list-disc"} marker:text-zinc-600`}>
          {items.map((it, j) => <li key={j} className={`text-zinc-300 ${it.sub ? "ml-4" : ""}`}>{inline(it.text, citations, `${k}i${j}`)}</li>)}
        </Tag>,
      );
      continue;
    }
    const para: string[] = [];
    while (i < lines.length && lines[i].trim() && !/^(#{1,4})\s/.test(lines[i].trim()) && !bullet.test(lines[i].trim()) && !isRow(lines[i])) { para.push(lines[i].trim()); i++; }
    blocks.push(<p key={k} className="my-1.5 text-zinc-300">{inline(para.join(" "), citations, k)}</p>);
  }
  return <div className="text-[13px] leading-relaxed">{blocks}</div>;
}

/** The bullets under a "Next steps" heading, without citation markers: offered as case tasks. */
export function nextSteps(text: string): string[] {
  const lines = text.split("\n");
  const at = lines.findIndex((l) => /^#{1,4}\s*(recommended\s+)?next steps/i.test(l.trim()));
  if (at < 0) return [];
  const out: string[] = [];
  for (const l of lines.slice(at + 1)) {
    const t = l.trim();
    if (/^#{1,4}\s/.test(t)) break;
    const m = /^([-*•]|\d+[.)])\s+(.*)$/.exec(t);
    if (m) out.push(m[2].replace(/\[[A-Z]\d{1,4}(?:\s*,\s*[A-Z]\d{1,4})*\]/g, "").replace(/\*\*/g, "").replace(/\s+([.,;:])/g, "$1").trim());
  }
  return out.filter(Boolean).slice(0, 20);
}
