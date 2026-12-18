/**
 * The Report Studio document: TipTap/ProseMirror JSON. Builders for templates, and the
 * Forensicator node types the editor, the PDF and the Word exports all understand:
 *
 *   citation   inline atom  { kind, id, label, detail }   a cited evidence item, finding, …
 *   liveBlock  block atom   { kind, params, title, columns, rows, total, refreshedAt }
 *                           a table of case data with the rows it showed when last refreshed
 *   pageBreak  block atom
 *
 * Shared by the browser editor and the server: no Node or DOM imports.
 */

export type Mark = { type: string; attrs?: Record<string, unknown> };
export type JNode = { type: string; attrs?: Record<string, unknown>; content?: JNode[]; text?: string; marks?: Mark[] };

/** record: any other record of the case, cited by the AI Analyst (a log event, a process…). */
export type CitationKind = "evidence" | "finding" | "timeline" | "ioc" | "analysis" | "record";
export type CitationAttrs = { kind: CitationKind; id: string; label: string; detail?: string | null; href?: string | null };

export type LiveKind = "findings" | "findingSummary" | "timeline" | "iocs" | "evidence" | "analyses" | "custody";
export type LiveRow = { cells: string[]; ref?: { kind: CitationKind; id: string } };
export type LiveAttrs = { kind: LiveKind; params: Record<string, unknown>; title: string; columns: string[]; rows: LiveRow[]; total: number; refreshedAt: string };

export const LIVE_TITLES: Record<LiveKind, string> = {
  findings: "Findings", findingSummary: "Findings by analysis and severity", timeline: "Timeline",
  iocs: "Indicators of compromise", evidence: "Evidence register", analyses: "Analyses", custody: "Chain of custody",
};

// ── Builders ─────────────────────────────────────────────────────────────────

export const text = (t: string, marks?: Mark[]): JNode => ({ type: "text", text: t, ...(marks?.length ? { marks } : {}) });
export const bold = (t: string): JNode => text(t, [{ type: "bold" }]);
export const italic = (t: string): JNode => text(t, [{ type: "italic" }]);
export const doc = (...content: JNode[]): JNode => ({ type: "doc", content });
export const heading = (level: number, t: string): JNode => ({ type: "heading", attrs: { level }, content: [text(t)] });
export const para = (...content: (JNode | string)[]): JNode => {
  const nodes = content.map((c) => (typeof c === "string" ? text(c) : c)).filter((n) => n.type !== "text" || n.text);
  return { type: "paragraph", ...(nodes.length ? { content: nodes } : {}) };
};
export const placeholder = (t: string): JNode => para(italic(t));
export const bullets = (items: (string | JNode[])[]): JNode => ({
  type: "bulletList",
  content: items.map((i) => ({ type: "listItem", content: [typeof i === "string" ? para(i) : para(...i)] })),
});
/** headers null: a table without a header row (label / value facts). */
export const table = (headers: string[] | null, rows: string[][]): JNode => ({
  type: "table",
  content: [
    ...(headers ? [{ type: "tableRow", content: headers.map((h) => ({ type: "tableHeader", content: [para(h)] })) }] : []),
    ...rows.map((r) => ({ type: "tableRow", content: r.map((c) => ({ type: "tableCell", content: [para(c)] })) })),
  ],
});
export const citation = (a: CitationAttrs): JNode => ({ type: "citation", attrs: a as unknown as Record<string, unknown> });
export const live = (a: LiveAttrs): JNode => ({ type: "liveBlock", attrs: a as unknown as Record<string, unknown> });
export const pageBreak = (): JNode => ({ type: "pageBreak" });

// ── Reading ──────────────────────────────────────────────────────────────────

export function walk(node: JNode, visit: (n: JNode) => void): void {
  visit(node);
  for (const c of node.content ?? []) walk(c, visit);
}

/** Inline citations in document order, each once: what the "Evidence cited" appendix lists
 *  (tables of case data are not citations: the evidence register is already in the report). */
export function citationsOf(d: JNode): CitationAttrs[] {
  const seen = new Map<string, CitationAttrs>();
  walk(d, (n) => {
    if (n.type === "citation") {
      const a = n.attrs as unknown as CitationAttrs;
      const key = `${a.kind}:${a.id}`;
      if (!seen.has(key)) seen.set(key, a);
    }
  });
  return [...seen.values()];
}

export function plainText(n: JNode): string {
  if (n.type === "text") return n.text ?? "";
  if (n.type === "citation") return `[${(n.attrs as unknown as CitationAttrs).label}]`;
  return (n.content ?? []).map(plainText).join(n.type === "paragraph" || n.type === "heading" ? "" : "\n");
}

export function headingsOf(d: JNode): { level: number; text: string }[] {
  const out: { level: number; text: string }[] = [];
  walk(d, (n) => { if (n.type === "heading") out.push({ level: Number(n.attrs?.level ?? 1), text: plainText(n) }); });
  return out;
}
