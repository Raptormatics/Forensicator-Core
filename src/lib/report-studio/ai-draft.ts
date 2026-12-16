/**
 * AI drafting of one report section. The prompt gives the model the case's facts (with short ids
 * it may cite: [F3] a finding, [E1] an evidence item, [T2] a timeline event), the report's other
 * text for consistency, and the section to write, in the report's language. The reply (plain
 * paragraphs, "- " bullets, **bold**) becomes report content; its [F3]-style references become
 * real citations, and ids the model made up are dropped.
 *
 * The analyst previews the draft and decides whether to insert it; a revision saved after an
 * insert is marked AI-assisted, and every request is in the audit log.
 */
import type { CaseData } from "./case-data";
import { SOURCE_LABEL } from "./case-data";
import { selectFindings } from "./live-blocks";
import { plainText, type CitationAttrs, type JNode } from "./doc";
import type { Lang } from "./i18n";

const LANG_NAME: Record<Lang, string> = { en: "English", fr: "French" };
const day = (d: Date | null) => (d ? d.toISOString().slice(0, 16).replace("T", " ") : "?");
const clip = (s: string | null | undefined, n: number) => { const t = (s ?? "").replace(/\s+/g, " ").trim(); return t.length > n ? t.slice(0, n) + "…" : t; };

export type DraftRefs = Map<string, CitationAttrs>;

/** The facts given to the model, with the ids it may cite. */
export function caseFacts(data: CaseData): { text: string; refs: DraftRefs } {
  const refs: DraftRefs = new Map();
  const lines: string[] = [];
  const c = data.case;
  lines.push(`CASE: CASE-${String(c.caseSeq).padStart(4, "0")} "${c.title}". Severity ${c.severity}, status ${c.status}, opened ${day(c.createdAt)}.`);
  if (c.description) lines.push(`DESCRIPTION: ${clip(c.description, 1500)}`);
  if (data.hosts.length) lines.push(`HOSTS: ${data.hosts.join(", ")}`);
  if (data.notes.length) lines.push("ANALYST NOTES:", ...data.notes.slice(-15).map((n) => `- ${day(n.createdAt)} ${n.author}: ${clip(n.content, 400)}`));

  const triaged = data.findings.some((f) => f.source === "investigation" && ["confirmed", "escalated", "resolved"].includes(f.status ?? ""));
  // Grouped as the report's tables group them (same finding and rule from one analysis = one
  // line, with its hosts): one id each, so the model doesn't cite eight copies of one finding.
  const groups = new Map<string, { f: ReturnType<typeof selectFindings>[number]; hosts: Set<string>; count: number; first: Date | null }>();
  for (const f of selectFindings(data, { minRank: 3, onlyTriaged: triaged, group: false })) {
    const key = `${f.source}|${f.title}|${f.category}`;
    const g = groups.get(key) ?? { f, hosts: new Set<string>(), count: 0, first: f.firstSeen };
    if (f.host) g.hosts.add(f.host);
    g.count += f.count;
    if (f.firstSeen && (!g.first || f.firstSeen < g.first)) g.first = f.firstSeen;
    if (f.rank > g.f.rank) g.f = f;
    groups.set(key, g);
  }
  const findings = [...groups.values()].sort((a, b) => b.f.rank - a.f.rank).slice(0, 30);
  if (findings.length) lines.push("FINDINGS (Important and Notable; false positives excluded):");
  findings.forEach(({ f, hosts, count, first }, i) => {
    const id = `F${i + 1}`;
    refs.set(id, { kind: "finding", id: f.id, label: f.title, detail: `${SOURCE_LABEL[f.source]} · ${f.severity}${hosts.size ? ` · ${[...hosts].join(", ")}` : ""}`, href: f.href });
    lines.push(`[${id}] ${f.severity} | ${SOURCE_LABEL[f.source]} | ${f.title} | ${f.category}${hosts.size ? ` | hosts ${[...hosts].join(", ")}` : ""}${count > 1 ? ` | ${count} occurrences` : ""}${first ? ` | first ${day(first)}` : ""}${f.status ? ` | ${f.status}` : ""}${f.summary ? ` | ${clip(f.summary, 300)}` : ""}`);
  });

  const rank: Record<string, number> = { Important: 4, Notable: 3, Interesting: 2, Informational: 1 };
  const seenEvents = new Set<string>();
  const events = data.timeline.filter((t) => (rank[t.severity] ?? 1) >= 3).filter((t) => {
    const k = `${t.title}|${t.timestamp.toISOString().slice(0, 16)}`;
    if (seenEvents.has(k)) return false;
    seenEvents.add(k); return true;
  }).slice(0, 30);
  if (events.length) lines.push("TIMELINE (Notable and above, UTC):");
  events.forEach((t, i) => {
    const id = `T${i + 1}`;
    refs.set(id, { kind: "timeline", id: t.id, label: t.title, detail: `${day(t.timestamp)} UTC${t.host ? ` · ${t.host}` : ""}`, href: null });
    lines.push(`[${id}] ${day(t.timestamp)} | ${t.severity} | ${t.title} | ${t.category}${t.host ? ` | ${t.host}` : ""}`);
  });

  const evidence = data.evidence.filter((e) => !e.derivedFromId && !e.reportOutput).slice(0, 30);
  if (evidence.length) lines.push("EVIDENCE (held in the Evidence Store):");
  evidence.forEach((e, i) => {
    const id = `E${i + 1}`;
    refs.set(id, { kind: "evidence", id: e.id, label: e.name, detail: e.sha256 ? `SHA-256 ${e.sha256}` : null, href: null });
    const extracted = data.evidence.filter((x) => x.derivedFromId === e.id).length;
    lines.push(`[${id}] ${e.name} | ${e.kind.replace(/_/g, " ")} | ${e.sizeBytes} bytes | SHA-256 ${e.sha256 ?? "pending"} | ${e.hashStatus}${extracted ? ` | ${extracted} files extracted from it` : ""}`);
  });

  if (data.iocs.length) lines.push(`INDICATORS (${data.iocs.length} in total, first 25): ${data.iocs.slice(0, 25).map((i) => `${i.type} ${i.value}`).join("; ")}`);
  if (data.analyses.length) lines.push(`ANALYSES PERFORMED: ${data.analyses.map((a) => `${a.kind} "${a.name}"${a.host ? ` (${a.host})` : ""}: ${a.findings} findings`).join("; ")}`);
  return { text: lines.join("\n"), refs };
}

/** The section under the heading titled `section` (until the next heading of its level or
 *  higher), and the rest of the report. Placeholders (italic-only paragraphs) are left out. */
export function splitSection(report: JNode, section: string): { current: string; others: string } {
  const blocks = report.content ?? [];
  const at = blocks.findIndex((b) => b.type === "heading" && plainText(b).trim() === section.trim());
  const isPlaceholder = (b: JNode) => b.type === "paragraph" && (b.content ?? []).length > 0 && (b.content ?? []).every((c) => c.type === "text" && (c.marks ?? []).some((m) => m.type === "italic"));
  const text = (bs: JNode[]) => bs.filter((b) => !isPlaceholder(b) && b.type !== "liveBlock").map(plainText).join("\n\n").replace(/\n{3,}/g, "\n\n");
  if (at < 0) return { current: "", others: text(blocks) };
  const level = Number(blocks[at].attrs?.level ?? 1);
  let end = at + 1;
  while (end < blocks.length && !(blocks[end].type === "heading" && Number(blocks[end].attrs?.level ?? 1) <= level)) end++;
  return { current: text(blocks.slice(at + 1, end)), others: text([...blocks.slice(0, at), ...blocks.slice(end)]) };
}

export function draftPrompt(o: { facts: string; report: JNode; reportTitle: string; section: string; instruction: string | null; lang: Lang }): string {
  const { current, others: rest } = splitSection(o.report, o.section);
  const others = rest.slice(0, 4000);
  return [
    `You are helping a digital forensics and incident response analyst write the report "${o.reportTitle}".`,
    `Write the section "${o.section}" in ${LANG_NAME[o.lang]}.`,
    o.instruction ? `The analyst asks: ${o.instruction}` : "",
    "",
    "Rules:",
    "- Use only the facts below. Do not invent hosts, users, addresses, times, file names or numbers.",
    `- Where a fact the section needs is not given, do not guess: write ${o.lang === "fr" ? "[à confirmer : <l'information manquante>]" : "[to confirm: <the missing information>]"}, naming the missing information in place of the angle brackets.`,
    "- When a sentence relies on a finding, a timeline event or an evidence item, add its id in square brackets right after it, e.g. [F2] or [E1]. Use only ids from the facts.",
    "- Write for the report's reader: clear, factual, no speculation presented as fact.",
    "- Output only the section's text: paragraphs separated by a blank line, lists as lines starting with \"- \", **bold** for emphasis. No heading, no title, no preamble, no closing remarks.",
    "",
    "FACTS",
    o.facts,
    "",
    "THE REST OF THE REPORT (for consistency; do not repeat it)",
    others,
    ...(current.trim() ? ["", "ALREADY IN THIS SECTION (it stays; write what it is missing, do not repeat it)", current.slice(0, 2000)] : []),
    "",
    `Now write the section "${o.section}".`,
  ].filter((l) => l !== null).join("\n");
}

/** Inline text with **bold** and [F1]-style references → text and citation nodes. */
function inline(text: string, refs: DraftRefs, used: Set<string>): JNode[] {
  const out: JNode[] = [];
  const parts = text.split(/(\*\*[^*]+\*\*|\[(?:[FET]\d{1,3})(?:\s*,\s*[FET]\d{1,3})*\])/g);
  for (const p of parts) {
    if (!p) continue;
    const bold = /^\*\*([^*]+)\*\*$/.exec(p);
    if (bold) { out.push({ type: "text", text: bold[1], marks: [{ type: "bold" }] }); continue; }
    const ref = /^\[([FET]\d{1,3}(?:\s*,\s*[FET]\d{1,3})*)\]$/.exec(p);
    if (ref) {
      const prev = new Set(out.filter((n) => n.type === "citation").slice(-3).map((n) => String((n.attrs as Record<string, unknown>).id)));
      for (const id of [...new Set(ref[1].split(/\s*,\s*/))].slice(0, 3)) {
        const a = refs.get(id);
        if (!a || prev.has(a.id)) continue; // an id the model made up, or the same item just cited
        used.add(id);
        if (out.length && out[out.length - 1].type === "text" && !/\s$/.test(out[out.length - 1].text ?? "")) out.push({ type: "text", text: " " });
        out.push({ type: "citation", attrs: a as unknown as Record<string, unknown> });
      }
      continue;
    }
    out.push({ type: "text", text: p });
  }
  // Merge neighbouring plain text (a removed reference splits it), then tidy spaces left before
  // punctuation and doubled spaces.
  const merged: JNode[] = [];
  for (const n of out) {
    const last = merged[merged.length - 1];
    if (n.type === "text" && last?.type === "text" && JSON.stringify(last.marks ?? []) === JSON.stringify(n.marks ?? [])) last.text = (last.text ?? "") + (n.text ?? "");
    else merged.push({ ...n });
  }
  return merged.map((n) => (n.type === "text" ? { ...n, text: (n.text ?? "").replace(/ +([.,;:])/g, "$1").replace(/ {2,}/g, " ") } : n)).filter((n) => n.type !== "text" || (n.text ?? "") !== "");
}

/** The model's reply → paragraphs and bullet lists. */
export function parseDraft(reply: string, refs: DraftRefs): { nodes: JNode[]; cited: string[]; toConfirm: number } {
  const used = new Set<string>();
  const text = reply.replace(/\r\n/g, "\n").replace(/^```[a-z]*\n|```$/gm, "").trim();
  const nodes: JNode[] = [];
  for (const block of text.split(/\n\s*\n/)) {
    const lines = block.split("\n").map((l) => l.trim()).filter(Boolean);
    if (!lines.length) continue;
    // A heading the model added anyway, or a lone title line: drop it.
    if (lines.length === 1 && /^#{1,6}\s/.test(lines[0])) continue;
    // Runs of list lines become a list; the lines around them, paragraphs ("…artifacts:" then "- …").
    const isItem = (l: string) => /^([-*•]|\d+[.)])\s+/.test(l);
    for (let i = 0; i < lines.length;) {
      let j = i;
      if (isItem(lines[i])) {
        while (j < lines.length && isItem(lines[j])) j++;
        const items = lines.slice(i, j);
        const ordered = items.every((l) => /^\d+[.)]\s+/.test(l));
        nodes.push({
          type: ordered ? "orderedList" : "bulletList",
          content: items.map((l) => ({ type: "listItem", content: [{ type: "paragraph", content: inline(l.replace(/^([-*•]|\d+[.)])\s+/, ""), refs, used) }] })),
        });
      } else {
        while (j < lines.length && !isItem(lines[j])) j++;
        const content = inline(lines.slice(i, j).map((l) => l.replace(/^#{1,6}\s+/, "")).join(" "), refs, used);
        if (content.length) nodes.push({ type: "paragraph", content });
      }
      i = j;
    }
  }
  return { nodes, cited: [...used], toConfirm: (text.match(/\[(?:to confirm|à confirmer)[^\]]*\]/gi) ?? []).length };
}
