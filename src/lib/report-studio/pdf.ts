/**
 * Report Studio → PDF (pdfmake, already used by Core; no browser on the server). Walks the
 * editor's JSON: cover, contents from the headings, the body, numbered citations and the
 * "Evidence cited" appendix. A light, print layout; "DRAFT" in the header and footer until
 * the report is final.
 */
import path from "path";
// eslint-disable-next-line @typescript-eslint/no-require-imports
const pdfMake = require("pdfmake");
import type { Content, TDocumentDefinitions, ContentText } from "pdfmake/interfaces";
import { citationsOf, type CitationAttrs, type JNode, type LiveAttrs, type Mark } from "./doc";

const pdfmakeDir = path.join(process.cwd(), "node_modules/pdfmake");
pdfMake.setFonts({
  Roboto: {
    normal: path.join(pdfmakeDir, "build/fonts/Roboto/Roboto-Regular.ttf"),
    bold: path.join(pdfmakeDir, "build/fonts/Roboto/Roboto-Medium.ttf"),
    italics: path.join(pdfmakeDir, "build/fonts/Roboto/Roboto-Italic.ttf"),
    bolditalics: path.join(pdfmakeDir, "build/fonts/Roboto/Roboto-MediumItalic.ttf"),
  },
});
pdfMake.setLocalAccessPolicy(() => true);
pdfMake.setUrlAccessPolicy(() => false); // images in reports are data: URLs; nothing remote

const ACCENT = "#0f766e";
const MUTED = "#6b7280";

export type CitedDetail = { title: string; lines: string[] };
export type PdfInput = {
  doc: JNode;
  title: string;
  caseLabel: string;
  author: string;
  status: "draft" | "final" | string;
  revision: number;
  /** Extra appendix detail per citation key ("evidence:<id>"): hashes, custody, where from. */
  cited?: Map<string, CitedDetail>;
};

type Ctx = { cite: Map<string, number> };

function inline(nodes: JNode[] | undefined, ctx: Ctx): ContentText[] {
  const out: ContentText[] = [];
  for (const n of nodes ?? []) {
    if (n.type === "text") {
      const t: ContentText = { text: n.text ?? "" };
      for (const m of (n.marks ?? []) as Mark[]) {
        if (m.type === "bold") t.bold = true;
        else if (m.type === "italic") t.italics = true;
        else if (m.type === "underline") t.decoration = "underline";
        else if (m.type === "strike") t.decoration = "lineThrough";
        else if (m.type === "code") { t.background = "#f3f4f6"; t.fontSize = 9; }
        else if (m.type === "link" && typeof m.attrs?.href === "string" && /^https?:|^mailto:/.test(m.attrs.href)) { t.link = m.attrs.href; t.color = ACCENT; t.decoration = "underline"; }
      }
      out.push(t);
    } else if (n.type === "hardBreak") {
      out.push({ text: "\n" });
    } else if (n.type === "citation") {
      const a = n.attrs as unknown as CitationAttrs;
      const num = ctx.cite.get(`${a.kind}:${a.id}`);
      out.push({ text: a.label, bold: true }, { text: num ? ` [${num}]` : "", color: ACCENT, fontSize: 8, linkToDestination: num ? `cite-${num}` : undefined });
    }
  }
  return out;
}

/** A long unbroken token (a URL, a hash, a path) can't wrap at spaces: let only such cells break
 *  anywhere, so ordinary words still wrap whole. No characters are added, so copied text is exact. */
const longToken = (t: string) => /\S{31,}/.test(t);

function liveTable(a: LiveAttrs): Content[] {
  const rows = a.rows.map((r) => r.cells.map((c) => ({ text: c, fontSize: 8, ...(longToken(c) ? { wordBreak: "break-all" } : {}) }) as ContentText));  // wordBreak: pdfmake 0.3, not in @types
  const note = a.total > a.rows.length ? `Showing ${a.rows.length} of ${a.total}. ` : "";
  // All-"auto" columns overflow the page on unbreakable text (a SHA-256): the column with the
  // longest text takes the remaining width instead, and the others size to their content.
  const longest = a.columns.map((c, i) => Math.max(c.length, ...a.rows.map((r) => (r.cells[i] ?? "").length)));
  const wide = longest.indexOf(Math.max(...longest));
  const widths = a.columns.map((_, i) => (i === wide ? "*" : "auto"));
  return [
    { text: a.title, bold: true, fontSize: 10, margin: [0, 6, 0, 3] },
    a.rows.length
      ? {
          table: { headerRows: 1, widths, dontBreakRows: true, body: [a.columns.map((c) => ({ text: c, bold: true, fontSize: 8, fillColor: "#f3f4f6" })), ...rows] },
          layout: "lightHorizontalLines", margin: [0, 0, 0, 2],
        }
      : { text: "None.", italics: true, color: MUTED, fontSize: 9 },
    { text: `${note}Data as of ${a.refreshedAt.replace("T", " ").slice(0, 16)} UTC.`, fontSize: 7, color: MUTED, margin: [0, 0, 0, 8] },
  ];
}

function block(n: JNode, ctx: Ctx): Content[] {
  switch (n.type) {
    case "heading": {
      const level = Number(n.attrs?.level ?? 1);
      return [{ text: inline(n.content, ctx), style: `h${Math.min(level, 3)}`, tocItem: level <= 2 } as Content];
    }
    case "paragraph":
      return [{ text: inline(n.content, ctx).length ? inline(n.content, ctx) : " ", margin: [0, 0, 0, 6] }];
    case "bulletList":
    case "orderedList": {
      const items = (n.content ?? []).map((li) => ({ stack: (li.content ?? []).flatMap((c) => block(c, ctx)) }));
      return [n.type === "bulletList" ? { ul: items, margin: [0, 0, 0, 6] } : { ol: items, margin: [0, 0, 0, 6] }];
    }
    case "blockquote":
      return [{ table: { widths: ["*"], body: [[{ stack: (n.content ?? []).flatMap((c) => block(c, ctx)), border: [true, false, false, false], borderColor: ["#9ca3af", "", "", ""] }]] }, layout: { defaultBorder: false, vLineWidth: () => 2, vLineColor: () => "#9ca3af", paddingLeft: () => 8 }, margin: [0, 0, 0, 6] } as Content];
    case "codeBlock":
      return [{ text: (n.content ?? []).map((c) => c.text ?? "").join(""), fontSize: 8, background: "#f3f4f6", preserveLeadingSpaces: true, margin: [0, 0, 0, 6] }];
    case "horizontalRule":
      return [{ canvas: [{ type: "line", x1: 0, y1: 0, x2: 515, y2: 0, lineWidth: 0.5, lineColor: "#d1d5db" }], margin: [0, 4, 0, 8] }];
    case "pageBreak":
      return [{ text: "", pageBreak: "after" }];
    case "image": {
      const src = String(n.attrs?.src ?? "");
      return src.startsWith("data:image/") ? [{ image: src, fit: [515, 400], margin: [0, 0, 0, 6] }] : [];
    }
    case "table": {
      const body = (n.content ?? []).map((row) => (row.content ?? []).map((cell) => ({
        stack: (cell.content ?? []).flatMap((c) => block(c, ctx)), fontSize: 9, ...(cell.type === "tableHeader" ? { bold: true, fillColor: "#f3f4f6" } : {}),
      })));
      const cols = Math.max(...body.map((r) => r.length), 1);
      for (const r of body) while (r.length < cols) r.push({ stack: [], fontSize: 9 });
      return [{ table: { widths: Array(cols).fill("*"), body }, layout: "lightHorizontalLines", margin: [0, 0, 0, 8] }];
    }
    case "liveBlock":
      return liveTable(n.attrs as unknown as LiveAttrs);
    default:
      return (n.content ?? []).flatMap((c) => block(c, ctx));
  }
}

export async function reportPdf(input: PdfInput): Promise<Buffer> {
  const cited = citationsOf(input.doc);
  const ctx: Ctx = { cite: new Map(cited.map((c, i) => [`${c.kind}:${c.id}`, i + 1])) };
  const draft = input.status !== "final";
  const body = (input.doc.content ?? []).flatMap((n) => block(n, ctx));
  const appendix: Content[] = cited.length
    ? [
        { text: "Evidence cited", style: "h2", pageBreak: "before", tocItem: true },
        ...cited.map((c: CitationAttrs, i) => {
          const extra = input.cited?.get(`${c.kind}:${c.id}`);
          return {
            id: `cite-${i + 1}`, margin: [0, 0, 0, 6],
            stack: [
              { text: [{ text: `[${i + 1}] `, color: ACCENT, bold: true }, { text: extra?.title ?? c.label, bold: true }, { text: `  (${c.kind})`, color: MUTED, fontSize: 8 }] },
              ...(extra?.lines ?? (c.detail ? [c.detail] : [])).map((l) => ({ text: l, fontSize: 8, color: "#374151" })),
            ],
          } as Content;
        }),
      ]
    : [];

  const def: TDocumentDefinitions = {
    pageSize: "A4",
    pageMargins: [40, 54, 40, 50],
    info: { title: input.title, author: input.author, subject: input.caseLabel, creator: "Forensicator Report Studio" },
    header: (page) => (page === 1 ? null : { columns: [{ text: input.title, fontSize: 8, color: MUTED }, { text: draft ? "DRAFT" : input.caseLabel, fontSize: 8, color: draft ? "#b91c1c" : MUTED, alignment: "right" }], margin: [40, 24, 40, 0] }),
    footer: (page, pages) => ({
      columns: [
        { text: `${input.caseLabel} · ${draft ? `Draft, revision ${input.revision}` : `Final, revision ${input.revision}`} · Confidential`, fontSize: 7, color: MUTED },
        { text: `${page} / ${pages}`, fontSize: 7, color: MUTED, alignment: "right" },
      ],
      margin: [40, 16, 40, 0],
    }),
    content: [
      { text: input.caseLabel, color: ACCENT, fontSize: 10, margin: [0, 140, 0, 8] },
      { text: input.title, fontSize: 24, bold: true, margin: [0, 0, 0, 16] },
      { text: `Prepared by ${input.author}`, color: MUTED },
      { text: new Date().toISOString().slice(0, 10), color: MUTED, margin: [0, 0, 0, 24] },
      ...(draft ? [{ text: "DRAFT — not for distribution", color: "#b91c1c", bold: true }] : []),
      { text: "", pageBreak: "after" },
      { toc: { title: { text: "Contents", style: "h2" } } },
      { text: "", pageBreak: "after" },
      ...body,
      ...appendix,
    ] as Content[],
    styles: {
      h1: { fontSize: 18, bold: true, margin: [0, 6, 0, 8] },
      h2: { fontSize: 14, bold: true, color: ACCENT, margin: [0, 14, 0, 6] },
      h3: { fontSize: 11, bold: true, margin: [0, 10, 0, 4] },
    },
    defaultStyle: { font: "Roboto", fontSize: 10, lineHeight: 1.25, color: "#111827" },
  };
  return pdfMake.createPdf(def).getBuffer();
}
