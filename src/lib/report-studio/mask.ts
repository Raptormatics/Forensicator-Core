/**
 * Masking at export: literal or regex rules replace text in what is exported ("j.smith@corp.com"
 * → "User A"). The stored report is never changed. Applied to every string an export shows: the
 * text, citations, tables of case data, links, the title, the author and the "Evidence cited"
 * appendix. Text split across formatting (half bold) is not matched: the preview shows it.
 *
 * Pure: shared by the preview and every export format.
 */
import type { CitationAttrs, JNode, LiveAttrs, Mark } from "./doc";
import type { ExportModel } from "./export-model";

export type MaskKind = "literal" | "regex";
export type MaskRule = { id: string; find: string; replace: string; kind: MaskKind; caseSensitive: boolean };

export const MAX_FIND = 300;

/** A reason the rule can't be used, or null. */
export function ruleProblem(r: { find?: unknown; replace?: unknown; kind?: unknown }): string | null {
  if (typeof r.find !== "string" || !r.find.trim()) return "Enter the text to mask.";
  if (r.find.length > MAX_FIND) return `The text to mask is limited to ${MAX_FIND} characters.`;
  if (typeof r.replace !== "string") return "Enter the replacement (it may be empty).";
  if (r.replace.length > MAX_FIND) return `The replacement is limited to ${MAX_FIND} characters.`;
  if (r.kind !== "literal" && r.kind !== "regex") return "The rule is literal text or a regular expression.";
  if (r.kind === "regex") {
    let re: RegExp;
    try { re = new RegExp(r.find, "g"); } catch (e) { return `Not a valid regular expression: ${(e as Error).message}`; }
    if (re.test("")) return "The regular expression matches empty text: it would mask between every character.";
  }
  return null;
}

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

type Compiled = { rule: MaskRule; re: RegExp };

/** Longer literal text first ("j.smith@corp.com" before "corp.com"), then regular expressions. */
function compile(rules: MaskRule[]): Compiled[] {
  const ordered = [
    ...rules.filter((r) => r.kind === "literal").sort((a, b) => b.find.length - a.find.length),
    ...rules.filter((r) => r.kind === "regex"),
  ];
  return ordered.flatMap((rule) => {
    if (ruleProblem(rule)) return [];
    const flags = rule.caseSensitive ? "g" : "gi";
    return [{ rule, re: new RegExp(rule.kind === "literal" ? escapeRe(rule.find) : rule.find, flags) }];
  });
}

export type MaskResult = { model: ExportModel; counts: Record<string, number> };

/** For the preview: each replacement wrapped in these (private-use characters, never in a
 *  report), which the HTML renderer shows highlighted. */
export const MARK_OPEN = "\uE000";
export const MARK_CLOSE = "\uE001";
export const stripMarks = (s: string) => s.replace(/[\uE000\uE001]/g, "");

export function maskModel(model: ExportModel, rules: MaskRule[], opts: { highlight?: boolean } = {}): MaskResult {
  const counts: Record<string, number> = Object.fromEntries(rules.map((r) => [r.id, 0]));
  if (!rules.length) return { model, counts };
  const compiled = compile(rules);
  const m = (s: string): string => {
    let out = s;
    for (const { rule, re } of compiled) {
      re.lastIndex = 0;
      out = out.replace(re, () => { counts[rule.id]++; return opts.highlight ? MARK_OPEN + rule.replace + MARK_CLOSE : rule.replace; });
    }
    return out;
  };
  const mOpt = (s: string | null | undefined) => (typeof s === "string" ? m(s) : s);

  const node = (n: JNode): JNode => {
    const out: JNode = { ...n };
    if (typeof n.text === "string") out.text = m(n.text);
    if (n.marks) out.marks = n.marks.map((k: Mark) => (k.type === "link" && typeof k.attrs?.href === "string" ? { ...k, attrs: { ...k.attrs, href: m(k.attrs.href) } } : k));
    if (n.type === "citation" && n.attrs) {
      const a = n.attrs as unknown as CitationAttrs;
      out.attrs = { ...n.attrs, label: m(a.label), detail: mOpt(a.detail) ?? null };
    } else if (n.type === "liveBlock" && n.attrs) {
      const a = n.attrs as unknown as LiveAttrs;
      out.attrs = { ...n.attrs, title: m(a.title), columns: a.columns.map(m), rows: a.rows.map((r) => ({ ...r, cells: r.cells.map(m) })) };
    } else if (n.type === "image" && n.attrs) {
      out.attrs = { ...n.attrs, alt: mOpt(n.attrs.alt as string | null), title: mOpt(n.attrs.title as string | null) };
    }
    if (n.content) out.content = n.content.map(node);
    return out;
  };

  const masked: ExportModel = {
    ...model,
    title: m(model.title),
    caseLabel: m(model.caseLabel),
    author: m(model.author),
    doc: node(model.doc),
    cited: model.cited.map((c) => ({ ...c, label: m(c.label), detail: mOpt(c.detail) ?? null })),
    citedDetail: new Map([...model.citedDetail].map(([k, v]) => [k, { title: m(v.title), lines: v.lines.map(m) }])),
  };
  return { model: masked, counts };
}
