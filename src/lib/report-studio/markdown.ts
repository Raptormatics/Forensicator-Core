/**
 * Report Studio → Markdown (GitHub-flavoured), for tickets and wikis. Tables of case data become
 * pipe tables, citations link to the "Evidence cited" list at the end. Images are left out (a
 * data: URL would swamp a ticket); a note says where one was.
 */
import type { CitationAttrs, JNode, LiveAttrs, Mark } from "./doc";
import { citeKey, citeNumbers, revisionLabel, type ExportModel } from "./export-model";
import { stripMarks } from "./mask";
import { phrases, type Phrases } from "./i18n";

/** Characters Markdown would read as formatting. */
const esc = (s: string) => stripMarks(s).replace(/([\\`*_[\]<>|#~])/g, "\\$1");
const cell = (s: string) => esc(s).replace(/\r?\n/g, "<br>") || " ";
const safeHref = (h: unknown) => (typeof h === "string" && /^(https?:|mailto:)/i.test(h) ? stripMarks(h).replace(/[()\s]/g, encodeURIComponent) : null);

type Ctx = { cite: Map<string, number>; P: Phrases };

function inline(nodes: JNode[] | undefined, ctx: Ctx): string {
  return (nodes ?? []).map((n) => {
    if (n.type === "text") {
      const raw = n.text ?? "";
      const marks = (n.marks ?? []) as Mark[];
      if (marks.some((m) => m.type === "code")) return "`" + stripMarks(raw).replace(/`/g, "'") + "`";
      let t = esc(raw);
      if (!t.trim()) return t;
      for (const m of marks) {
        if (m.type === "bold") t = `**${t}**`;
        else if (m.type === "italic") t = `*${t}*`;
        else if (m.type === "strike") t = `~~${t}~~`;
        else if (m.type === "link") { const href = safeHref(m.attrs?.href); if (href) t = `[${t}](${href})`; }
      }
      return t;
    }
    if (n.type === "hardBreak") return "  \n";
    if (n.type === "citation") {
      const a = n.attrs as unknown as CitationAttrs;
      const num = ctx.cite.get(citeKey(a));
      return `**${esc(a.label)}**${num ? ` [\\[${num}\\]](#cite-${num})` : ""}`;
    }
    return "";
  }).join("");
}

function pipeTable(head: string[], rows: string[][]): string {
  const cols = Math.max(head.length, ...rows.map((r) => r.length), 1);
  const pad = (r: string[]) => Array.from({ length: cols }, (_, i) => r[i] ?? " ");
  return [`| ${pad(head).join(" | ")} |`, `| ${Array(cols).fill("---").join(" | ")} |`, ...rows.map((r) => `| ${pad(r).join(" | ")} |`)].join("\n");
}

function liveTable(a: LiveAttrs, P: Phrases): string {
  const note = a.total > a.rows.length ? P.out.showing(a.rows.length, a.total) : "";
  const t = a.rows.length ? pipeTable(a.columns.map(cell), a.rows.map((r) => a.columns.map((_, i) => cell(r.cells[i] ?? "")))) : `*${P.out.none}*`;
  return `**${esc(a.title)}**\n\n${t}\n\n*${note}${P.out.dataAsOf(a.refreshedAt.replace("T", " ").slice(0, 16))}*`;
}

function list(n: JNode, ctx: Ctx, depth: number): string {
  const start = Number(n.attrs?.start ?? 1);
  return (n.content ?? []).map((li, i) => {
    const marker = n.type === "orderedList" ? `${start + i}.` : "-";
    const indent = "   ".repeat(depth);
    const parts = (li.content ?? []).map((c, j) => {
      if (c.type === "bulletList" || c.type === "orderedList") return list(c, ctx, depth + 1);
      const text = c.type === "paragraph" ? inline(c.content, ctx) : block(c, ctx, depth + 1);
      return j === 0 ? `${indent}${marker} ${text}` : `${indent}   ${text}`;
    });
    return parts.join("\n");
  }).join("\n");
}

function block(n: JNode, ctx: Ctx, depth = 0): string {
  switch (n.type) {
    case "heading": return `${"#".repeat(Math.min(Math.max(Number(n.attrs?.level ?? 1), 1), 3) + 1)} ${inline(n.content, ctx)}`;
    case "paragraph": return inline(n.content, ctx);
    case "bulletList":
    case "orderedList": return list(n, ctx, depth);
    case "blockquote": return (n.content ?? []).map((c) => block(c, ctx)).join("\n\n").split("\n").map((l) => `> ${l}`).join("\n");
    case "codeBlock": return "```\n" + stripMarks((n.content ?? []).map((c) => c.text ?? "").join("")).replace(/```/g, "'''") + "\n```";
    case "horizontalRule": return "---";
    case "pageBreak": return "";
    case "image": return ctx.P.out.imageNotInMarkdown;
    case "table": {
      const rows = (n.content ?? []).map((r) => (r.content ?? []).map((c) => cell((c.content ?? []).map((x) => (x.type === "paragraph" ? inline(x.content, ctx) : "")).join(" "))));
      const hasHead = (n.content?.[0]?.content ?? []).every((c) => c.type === "tableHeader");
      // A table without a header row: GFM needs one, so an empty header.
      return hasHead && rows.length ? pipeTable(rows[0], rows.slice(1)) : pipeTable(rows[0]?.map(() => " ") ?? [], rows);
    }
    case "liveBlock": return liveTable(n.attrs as unknown as LiveAttrs, ctx.P);
    default: return (n.content ?? []).map((c) => block(c, ctx, depth)).join("\n\n");
  }
}

export function reportMarkdown(m: ExportModel): string {
  const P = phrases(m.lang);
  const ctx: Ctx = { cite: citeNumbers(m), P };
  const draft = m.status !== "final";
  const out: string[] = [
    `# ${esc(m.title)}`,
    `${esc(m.caseLabel)} · ${esc(P.out.preparedBy(m.author))} · ${m.date} · ${revisionLabel(m)}${draft ? ` · **${P.out.draftBanner}**` : ""}`,
    ...(m.doc.content ?? []).map((n) => block(n, ctx)).filter((s) => s.trim() !== ""),
  ];
  if (m.cited.length) {
    out.push(`## ${P.out.evidenceCited}`);
    m.cited.forEach((c, i) => {
      const extra = m.citedDetail.get(citeKey(c));
      const lines = extra?.lines ?? (c.detail ? [c.detail] : []);
      out.push(`<a id="cite-${i + 1}"></a>**[${i + 1}] ${esc(extra?.title ?? c.label)}** (${P.citationKind[c.kind] ?? c.kind})${lines.map((l) => `  \n\`${stripMarks(l).replace(/`/g, "'")}\``).join("")}`);
    });
  }
  out.push(`---\n*${m.brand?.footer ? `${esc(m.brand.footer)} · ` : ""}${esc(m.caseLabel)} · ${revisionLabel(m)} · ${P.out.confidential}*`);
  return out.join("\n\n") + "\n";
}
