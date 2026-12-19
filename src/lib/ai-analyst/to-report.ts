/**
 * An AI Analyst answer as Report Studio content: a section with the answer's headings, lists and
 * tables, its [L3]-style ids turned into the report's own citations, so exports number them and
 * list them under "Evidence cited".
 *
 * Pure: no I/O (the save route stores it as a new revision).
 */
import { citation, heading, type CitationAttrs, type CitationKind, type JNode } from "@/lib/report-studio/doc";
import type { Citation } from "./sources";

const REPORT_KINDS = new Set<string>(["finding", "timeline", "ioc"] satisfies CitationKind[]);
/** A citation shows its label in the sentence: more than these after one claim can't be read. */
const MAX_TOGETHER = 3;

const clip = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1).trimEnd()}…` : s);

/** What the sentence shows, and the appendix's line. A finding has a title to show; the text of a
 *  process or a registry value would break the sentence, so it shows what the record is ("Mac
 *  process") and the appendix has the rest. */
export function reportCitation(c: Citation): CitationAttrs {
  const label = c.label.replace(/\s+/g, " ").trim();
  if (REPORT_KINDS.has(c.kind) && !c.caseRef) return { kind: c.kind as CitationKind, id: c.id, label: clip(label, 60), detail: c.detail, href: c.href };
  const type = c.kind.replace(/^host_/, "").replace(/^ram_/, "RAM ").replace(/^pcap_/, "network ").replace(/_/g, " ").replace(/^./, (x) => x.toUpperCase());
  // Another case's record: the report must not show it as one of its own case.
  if (c.caseRef) return { kind: "record", id: `${c.caseRef}:${c.kind}:${c.id}`, label: `${c.caseRef} ${type}`, detail: [label, c.detail].filter(Boolean).join(" · "), href: c.href };
  const short = !c.kind.startsWith("host_") && label.length <= 40;
  // Host artifacts start their detail with the type.
  const detail = c.detail?.toLowerCase().startsWith(type.toLowerCase()) ? c.detail.slice(type.length).replace(/^ · /, "") : c.detail;
  return { kind: "record", id: `${c.kind}:${c.id}`, label: short ? label : type, detail: [short ? type : label, detail].filter(Boolean).join(" · "), href: c.href };
}

/** Headings whose sections are advice to the analyst rather than findings. */
const WORKING = /^(gaps?|next steps?|recommended next steps?)\b/i;

export function answerSection(title: string, answer: string, citations: Record<string, Citation>, opts: { working: boolean }): { nodes: JNode[]; cited: number } {
  const used = new Set<string>(), left = new Set<string>();
  const text = (t: string, mark?: string): JNode => ({ type: "text", text: t, ...(mark ? { marks: [{ type: mark }] } : {}) });

  const inline = (s: string): JNode[] => {
    const out: JNode[] = [];
    for (const p of s.split(/(\*\*[^*]+\*\*|`[^`]+`|\[[A-Z]\d{1,4}(?:\s*,\s*[A-Z]\d{1,4})*\])/g)) {
      if (!p) continue;
      if (/^\*\*[^*]+\*\*$/.test(p)) { out.push(...p.slice(2, -2).split(/(`[^`]+`)/g).filter(Boolean).map((x) => (/^`.*`$/.test(x) ? text(x.slice(1, -1), "code") : text(x, "bold")))); continue; }
      if (/^`[^`]+`$/.test(p)) { out.push(text(p.slice(1, -1), "code")); continue; }
      if (!/^\[[A-Z]\d/.test(p)) { out.push(text(p)); continue; }
      let n = 0;
      for (const id of p.slice(1, -1).split(/\s*,\s*/)) {
        if (!citations[id]) continue;
        if (n++ >= MAX_TOGETHER) { left.add(id); continue; }
        used.add(id);
        const last = out[out.length - 1];
        if (last?.type === "citation") out.push(text(" "));
        else if (last?.type === "text" && !/\s$/.test(last.text ?? "")) last.text += " ";
        out.push(citation(reportCitation(citations[id])));
      }
    }
    return out.filter((x) => x.type !== "text" || x.text);
  };
  const para = (s: string): JNode => { const content = inline(s); return { type: "paragraph", ...(content.length ? { content } : {}) }; };

  const nodes: JNode[] = [heading(2, title)];
  const lines = answer.replace(/\r\n/g, "\n").split("\n");
  const isItem = (l: string) => /^\s*([-*•]|\d+[.)])\s+/.test(l);
  const isRow = (l: string) => /^\s*\|.*\|\s*$/.test(l);
  const isHeading = (l: string) => /^\s*#{1,6}\s+/.test(l);

  let skip = false;
  for (let i = 0; i < lines.length;) {
    const l = lines[i];
    if (isHeading(l)) {
      const t = l.replace(/^\s*#{1,6}\s+/, "").replace(/\*\*|`/g, "").replace(/\[[A-Z]\d{1,4}[^\]]*\]/g, "").trim();
      skip = !opts.working && WORKING.test(t);
      if (!skip && t) nodes.push(heading(3, t));
      i++; continue;
    }
    if (skip || !l.trim()) { i++; continue; }
    if (isRow(l)) {
      const rows: string[][] = [];
      for (; i < lines.length && isRow(lines[i]); i++) {
        if (!/^[\s|:-]+$/.test(lines[i])) rows.push(lines[i].trim().replace(/^\||\|$/g, "").split("|").map((c) => c.trim()));
      }
      const width = Math.max(...rows.map((r) => r.length));
      nodes.push({ type: "table", content: rows.map((r, n) => ({ type: "tableRow", content: Array.from({ length: width }, (_, c) => ({ type: n === 0 && rows.length > 1 ? "tableHeader" : "tableCell", content: [para(r[c] ?? "")] })) })) });
      continue;
    }
    if (isItem(l)) {
      const items: { depth: number; text: string; ordered: boolean }[] = [];
      for (; i < lines.length && (isItem(lines[i]) || (/^\s{2,}\S/.test(lines[i]) && !isRow(lines[i]))); i++) {
        const x = lines[i];
        if (!isItem(x)) { items[items.length - 1].text += ` ${x.trim()}`; continue; }
        items.push({ depth: /^\s*/.exec(x)![0].replace(/\t/g, "    ").length, text: x.replace(/^\s*([-*•]|\d+[.)])\s+/, ""), ordered: /^\s*\d/.test(x) });
      }
      const list = (from: number, to: number): JNode[] => {
        const out: JNode[] = [];
        for (let a = from; a < to;) {
          const it = items[a];
          let b = a + 1;
          while (b < to && items[b].depth > it.depth + 1) b++;
          const type = it.ordered ? "orderedList" : "bulletList";
          const li: JNode = { type: "listItem", content: [para(it.text), ...list(a + 1, b)] };
          if (out[out.length - 1]?.type === type) out[out.length - 1].content!.push(li);
          else out.push({ type, content: [li] });
          a = b;
        }
        return out;
      };
      nodes.push(...list(0, items.length));
      continue;
    }
    const p: string[] = [];
    for (; i < lines.length && lines[i].trim() && !isHeading(lines[i]) && !isItem(lines[i]) && !isRow(lines[i]); i++) p.push(lines[i].trim());
    nodes.push(para(p.join(" ")));
  }
  const rest = [...left].filter((id) => !used.has(id));
  if (rest.length) {
    nodes.push({ type: "paragraph", content: [text("Also based on: "), ...rest.flatMap((id, n) => [...(n ? [text("; ")] : []), citation(reportCitation(citations[id]))])] });
  }
  return { nodes, cited: used.size + rest.length };
}
