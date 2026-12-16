/**
 * Report Studio → Word (.docx) with the `docx` library (MIT); no LibreOffice. The same mapping as
 * the PDF: cover, contents (a Word field, filled in when the document opens), the body, numbered
 * citations linked to the "Evidence cited" appendix. Built-in style names (Title, Heading 1–3),
 * so an organisation's Word styles restyle it.
 *
 * With an organisation letterhead (Enterprise): the letterhead .docx is kept as it is (header,
 * footer, page setup, styles) and the report goes where its {{report}} placeholder is; {{title}},
 * {{case}}, {{author}}, {{date}}, {{status}} anywhere in it, header and footer included, are
 * filled in. Lists are then written as typed bullets and numbers: the letterhead's numbering
 * definitions can't be relied on.
 */
import {
  AlignmentType, BorderStyle, Bookmark, Document, ExternalHyperlink, Footer, Header, HeadingLevel, ImageRun,
  InternalHyperlink, LevelFormat, Packer, PageBreak, PageNumber, Paragraph, PatchType, ShadingType, Table,
  SimpleField, TableCell, TableLayoutType, TableRow, TabStopType, TextRun, WidthType, patchDocument,
  type FileChild, type ParagraphChild,
} from "docx";
import type { CitationAttrs, JNode, LiveAttrs, Mark } from "./doc";
import { citeKey, citeNumbers, revisionLabel, type ExportModel } from "./export-model";
import { phrases, type Phrases } from "./i18n";

const ACCENT = "0F766E";
const MUTED = "6B7280";
const RED = "B91C1C";
const HEAD_FILL = "F3F4F6";
const MAX_W = 600; // px at 96 dpi: A4 less margins

type Ctx = { cite: Map<string, number>; plainLists: boolean; listInstance: number; P: Phrases };

const anchor = (n: number) => `cite_${n}`; // Word bookmark names: letters, digits, underscore

// ── Images (data: URLs from the editor) ────────────────────────────────────────

function imageOf(src: string): { data: Buffer; type: "png" | "jpg" | "gif"; w: number; h: number } | null {
  const m = /^data:image\/(png|jpe?g|gif);base64,(.+)$/i.exec(src);
  if (!m) return null;
  const data = Buffer.from(m[2], "base64");
  const type = m[1].toLowerCase() === "png" ? "png" : m[1].toLowerCase() === "gif" ? "gif" : "jpg";
  let w = 0, h = 0;
  if (type === "png" && data.length > 24) { w = data.readUInt32BE(16); h = data.readUInt32BE(20); }
  else if (type === "gif" && data.length > 10) { w = data.readUInt16LE(6); h = data.readUInt16LE(8); }
  else if (type === "jpg") {
    let i = 2;
    while (i + 9 < data.length) {
      if (data[i] !== 0xff) { i++; continue; }
      const marker = data[i + 1];
      const len = data.readUInt16BE(i + 2);
      if (marker >= 0xc0 && marker <= 0xcf && ![0xc4, 0xc8, 0xcc].includes(marker)) { h = data.readUInt16BE(i + 5); w = data.readUInt16BE(i + 7); break; }
      i += 2 + len;
    }
  }
  if (!w || !h) return null;
  const scale = Math.min(1, MAX_W / w, 800 / h);
  return { data, type, w: Math.round(w * scale), h: Math.round(h * scale) };
}

// ── Inline ────────────────────────────────────────────────────────────────────

function runs(nodes: JNode[] | undefined, ctx: Ctx, base: { size?: number; bold?: boolean } = {}): ParagraphChild[] {
  const out: ParagraphChild[] = [];
  for (const n of nodes ?? []) {
    if (n.type === "text") {
      const marks = (n.marks ?? []) as Mark[];
      const has = (t: string) => marks.some((m) => m.type === t);
      const link = marks.find((m) => m.type === "link" && typeof m.attrs?.href === "string" && /^(https?:|mailto:)/.test(m.attrs.href as string));
      const run = new TextRun({
        text: n.text ?? "", bold: has("bold") || base.bold || undefined, italics: has("italic") || undefined,
        underline: has("underline") || link ? {} : undefined, strike: has("strike") || undefined,
        size: base.size, ...(has("code") ? { font: "Consolas", shading: { type: ShadingType.CLEAR, fill: HEAD_FILL, color: "auto" } } : {}),
        ...(link ? { color: ACCENT } : {}),
      });
      out.push(link ? new ExternalHyperlink({ link: link.attrs!.href as string, children: [run] }) : run);
    } else if (n.type === "hardBreak") {
      out.push(new TextRun({ text: "", break: 1 }));
    } else if (n.type === "citation") {
      const a = n.attrs as unknown as CitationAttrs;
      const num = ctx.cite.get(citeKey(a));
      out.push(new TextRun({ text: a.label, bold: true, size: base.size }));
      if (num) out.push(new InternalHyperlink({ anchor: anchor(num), children: [new TextRun({ text: ` [${num}]`, color: ACCENT, size: 16 })] }));
    }
  }
  return out;
}

// ── Blocks ────────────────────────────────────────────────────────────────────

const cellMargins = { top: 40, bottom: 40, left: 80, right: 80 };
const thin = { style: BorderStyle.SINGLE, size: 4, color: "D1D5DB" };
const tableBorders = { top: thin, bottom: thin, left: thin, right: thin, insideHorizontal: thin, insideVertical: thin };

/** Column shares of the width by content: never narrower than the longest word (so "420 MB" is
 *  not broken into "42 0 MB"), long values (hashes, paths) capped so they wrap instead. */
export function columnShares(columns: string[], rows: string[][]): number[] {
  const weight = columns.map((c, i) => {
    const cells = [c, ...rows.map((r) => r[i] ?? "")];
    const longestWord = Math.max(...cells.flatMap((t) => t.split(/\s+/).map((w) => Math.min(w.length, 24))));
    const longest = Math.max(...cells.map((t) => t.length));
    // + 3: room for the cell's padding, so a short word ("Size") still fits on one line.
    return Math.max(longestWord, Math.min(longest, 40)) + 3;
  });
  const total = weight.reduce((a, b) => a + b, 0) || 1;
  return weight.map((w) => (w / total) * 100);
}

function liveTable(a: LiveAttrs, P: Phrases): FileChild[] {
  const out: FileChild[] = [new Paragraph({ children: [new TextRun({ text: a.title, bold: true, size: 20 })], spacing: { before: 120, after: 60 }, keepNext: true })];
  if (!a.rows.length) out.push(new Paragraph({ children: [new TextRun({ text: P.out.none, italics: true, color: MUTED, size: 18 })] }));
  else {
    const shares = columnShares(a.columns, a.rows.map((r) => r.cells));
    const cell = (t: string, head: boolean, i: number) => new TableCell({
      children: [new Paragraph({ children: [new TextRun({ text: t, bold: head || undefined, size: 16 })] })],
      width: { size: `${Number(shares[i].toFixed(2))}%`, type: WidthType.PERCENTAGE },
      margins: cellMargins, ...(head ? { shading: { type: ShadingType.CLEAR, fill: HEAD_FILL, color: "auto" } } : {}),
    });
    out.push(new Table({
      width: { size: 100, type: WidthType.PERCENTAGE }, layout: TableLayoutType.FIXED, borders: tableBorders,
      rows: [
        new TableRow({ tableHeader: true, cantSplit: true, children: a.columns.map((c, i) => cell(c, true, i)) }),
        ...a.rows.map((r) => new TableRow({ cantSplit: true, children: a.columns.map((_, i) => cell(r.cells[i] ?? "", false, i)) })),
      ],
    }));
  }
  const note = a.total > a.rows.length ? P.out.showing(a.rows.length, a.total) : "";
  out.push(new Paragraph({ children: [new TextRun({ text: `${note}${P.out.dataAsOf(a.refreshedAt.replace("T", " ").slice(0, 16))}`, size: 14, color: MUTED })], spacing: { after: 160 } }));
  return out;
}

function listItems(n: JNode, ctx: Ctx, level: number): FileChild[] {
  const ordered = n.type === "orderedList";
  const instance = ++ctx.listInstance;
  const start = Number(n.attrs?.start ?? 1);
  return (n.content ?? []).flatMap((li, idx) => (li.content ?? []).flatMap((c, j): FileChild[] => {
    if (c.type === "bulletList" || c.type === "orderedList") return listItems(c, ctx, level + 1);
    const children = c.type === "paragraph" ? runs(c.content, ctx) : [];
    if (c.type !== "paragraph") return block(c, ctx);
    if (j > 0) return [new Paragraph({ children, indent: { left: 720 * (level + 1) }, spacing: { after: 60 } })];
    if (ctx.plainLists) {
      const marker = ordered ? `${start + idx}.` : "•";
      return [new Paragraph({ children: [new TextRun({ text: `${marker}\t` }), ...children], indent: { left: 720 * (level + 1), hanging: 360 }, tabStops: [{ type: TabStopType.LEFT, position: 720 * (level + 1) }], spacing: { after: 60 } })];
    }
    return [new Paragraph({ children, numbering: { reference: ordered ? "numbers" : "bullets", level: Math.min(level, 8), ...(ordered ? { instance } : {}) }, spacing: { after: 60 } })];
  }));
}

function block(n: JNode, ctx: Ctx): FileChild[] {
  switch (n.type) {
    case "heading": {
      const level = Math.min(Number(n.attrs?.level ?? 1), 3);
      return [new Paragraph({ heading: [HeadingLevel.HEADING_1, HeadingLevel.HEADING_2, HeadingLevel.HEADING_3][level - 1], children: runs(n.content, ctx) })];
    }
    case "paragraph":
      return [new Paragraph({ children: runs(n.content, ctx), spacing: { after: 120 } })];
    case "bulletList":
    case "orderedList":
      return listItems(n, ctx, 0);
    case "blockquote":
      return (n.content ?? []).flatMap((c) => (c.type === "paragraph"
        ? [new Paragraph({ children: runs(c.content, ctx), indent: { left: 360 }, border: { left: { style: BorderStyle.SINGLE, size: 12, color: "9CA3AF", space: 8 } }, spacing: { after: 120 } })]
        : block(c, ctx)));
    case "codeBlock": {
      const lines = (n.content ?? []).map((c) => c.text ?? "").join("").split("\n");
      return [new Paragraph({
        children: lines.map((l, i) => new TextRun({ text: l, font: "Consolas", size: 16, break: i ? 1 : undefined })),
        shading: { type: ShadingType.CLEAR, fill: HEAD_FILL, color: "auto" }, spacing: { after: 120 },
      })];
    }
    case "horizontalRule":
      return [new Paragraph({ children: [], border: { bottom: { style: BorderStyle.SINGLE, size: 6, color: "D1D5DB", space: 1 } }, spacing: { after: 160 } })];
    case "pageBreak":
      return [new Paragraph({ children: [new PageBreak()] })];
    case "image": {
      const img = imageOf(String(n.attrs?.src ?? ""));
      if (!img) return [new Paragraph({ children: [new TextRun({ text: ctx.P.out.imageNotExported, italics: true, color: MUTED })] })];
      return [new Paragraph({ children: [new ImageRun({ type: img.type, data: img.data, transformation: { width: img.w, height: img.h }, altText: { name: "image", title: String(n.attrs?.title ?? ""), description: String(n.attrs?.alt ?? "") } })], spacing: { after: 120 } })];
    }
    case "table": {
      const rows = (n.content ?? []).filter((r) => r.type === "tableRow");
      if (!rows.length) return [];
      return [new Table({
        width: { size: 100, type: WidthType.PERCENTAGE }, borders: tableBorders,
        rows: rows.map((r) => new TableRow({
          children: (r.content ?? []).map((c) => {
            const head = c.type === "tableHeader";
            const paras = (c.content ?? []).flatMap((x) => (x.type === "paragraph" ? [new Paragraph({ children: runs(x.content, ctx, { size: 18, bold: head }) })] : block(x, ctx))) as (Paragraph | Table)[];
            return new TableCell({
              children: paras.length ? paras : [new Paragraph({ children: [] })], margins: cellMargins,
              columnSpan: Number(c.attrs?.colspan ?? 1) > 1 ? Number(c.attrs?.colspan) : undefined,
              rowSpan: Number(c.attrs?.rowspan ?? 1) > 1 ? Number(c.attrs?.rowspan) : undefined,
              ...(head ? { shading: { type: ShadingType.CLEAR, fill: HEAD_FILL, color: "auto" } } : {}),
            });
          }),
        })),
      }), new Paragraph({ children: [], spacing: { after: 60 } })];
    }
    case "liveBlock":
      return liveTable(n.attrs as unknown as LiveAttrs, ctx.P);
    default:
      return (n.content ?? []).flatMap((c) => block(c, ctx));
  }
}

function appendix(m: ExportModel): FileChild[] {
  if (!m.cited.length) return [];
  const P = phrases(m.lang);
  return [
    new Paragraph({ heading: HeadingLevel.HEADING_2, pageBreakBefore: true, children: [new TextRun(P.out.evidenceCited)] }),
    ...m.cited.flatMap((c, i) => {
      const extra = m.citedDetail.get(citeKey(c));
      const lines = extra?.lines ?? (c.detail ? [c.detail] : []);
      return [
        new Paragraph({
          keepNext: lines.length > 0, spacing: { before: 120, after: 20 },
          children: [
            new Bookmark({ id: anchor(i + 1), children: [new TextRun({ text: `[${i + 1}] `, bold: true, color: ACCENT })] }),
            new TextRun({ text: extra?.title ?? c.label, bold: true }),
            new TextRun({ text: `  (${P.citationKind[c.kind] ?? c.kind})`, color: MUTED, size: 16 }),
          ],
        }),
        ...lines.map((l, j) => new Paragraph({ children: [new TextRun({ text: l, size: 16, color: "374151" })], keepNext: j < lines.length - 1, spacing: { after: 0 } })),
      ];
    }),
  ];
}

function titleBlock(m: ExportModel, withLogo: boolean): FileChild[] {
  const draft = m.status !== "final";
  const P = phrases(m.lang);
  return [
    ...(withLogo && m.brand?.logo ? (() => {
      const img = imageOf(`data:image/${m.brand.logo.type === "jpg" ? "jpeg" : "png"};base64,${m.brand.logo.data.toString("base64")}`);
      return img ? [new Paragraph({ children: [new ImageRun({ type: img.type, data: img.data, transformation: { width: Math.min(img.w, 240), height: Math.round(img.h * Math.min(1, 240 / img.w)) } })], spacing: { after: 1200 } })] : [];
    })() : [new Paragraph({ children: [], spacing: { before: 2400 } })]),
    new Paragraph({ children: [new TextRun({ text: m.caseLabel, color: ACCENT, size: 20 })], spacing: { after: 120 } }),
    new Paragraph({ heading: HeadingLevel.TITLE, children: [new TextRun(m.title)] }),
    new Paragraph({ children: [new TextRun({ text: P.out.preparedBy(m.author), color: MUTED })] }),
    new Paragraph({ children: [new TextRun({ text: m.date, color: MUTED })], spacing: { after: 360 } }),
    ...(draft ? [new Paragraph({ children: [new TextRun({ text: P.out.draftBanner, color: RED, bold: true })] })] : []),
    new Paragraph({ children: [new PageBreak()] }),
    new Paragraph({ children: [new TextRun({ text: P.out.contents, bold: true, size: 28, color: ACCENT })], spacing: { after: 160 } }),
    // A plain TOC field, filled in by Word when the document opens (updateFields). Not the
    // library's TableOfContents: its content-control wrapper makes Word crash when a document is
    // closed after "Save as PDF" (Word 16, seen 2026-12).
    new Paragraph({ children: [new SimpleField('TOC \\o "1-2" \\h \\z \\u', P.out.updateToc)] }),
    new Paragraph({ children: [new PageBreak()] }),
  ];
}

const numbering = {
  config: [
    { reference: "bullets", levels: Array.from({ length: 9 }, (_, l) => ({ level: l, format: LevelFormat.BULLET, text: ["•", "◦", "▪"][l % 3], alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 720 * (l + 1), hanging: 360 } } } })) },
    { reference: "numbers", levels: Array.from({ length: 9 }, (_, l) => ({ level: l, format: [LevelFormat.DECIMAL, LevelFormat.LOWER_LETTER, LevelFormat.LOWER_ROMAN][l % 3], text: `%${l + 1}.`, alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 720 * (l + 1), hanging: 360 } } } })) },
  ],
};

export async function reportDocx(m: ExportModel, letterhead?: Buffer | null): Promise<Buffer> {
  const draft = m.status !== "final";
  if (letterhead) {
    const ctx: Ctx = { cite: citeNumbers(m), plainLists: true, listInstance: 0, P: phrases(m.lang) };
    const body = [...titleBlock(m, false), ...(m.doc.content ?? []).flatMap((n) => block(n, ctx)), ...appendix(m)];
    const text = (t: string) => ({ type: PatchType.PARAGRAPH, children: [new TextRun(t)] });
    const out = await patchDocument({
      outputType: "nodebuffer", data: letterhead, keepOriginalStyles: true,
      patches: {
        report: { type: PatchType.DOCUMENT, children: body },
        title: text(m.title), case: text(m.caseLabel), author: text(m.author), date: text(m.date), status: text(revisionLabel(m)),
      },
    });
    return Buffer.from(out);
  }

  const ctx: Ctx = { cite: citeNumbers(m), plainLists: false, listInstance: 0, P: phrases(m.lang) };
  const footerLine = m.brand?.footer ? `${m.brand.footer} · ` : "";
  const document = new Document({
    creator: "Forensicator Report Studio", title: m.title, subject: m.caseLabel, description: revisionLabel(m),
    features: { updateFields: true },
    numbering,
    styles: {
      default: {
        document: { run: { font: "Calibri", size: 21, color: "111827" }, paragraph: { spacing: { line: 276 } } },
        title: { run: { font: "Calibri", size: 48, bold: true, color: "111827" }, paragraph: { spacing: { after: 240 } } },
        heading1: { run: { font: "Calibri", size: 34, bold: true, color: "111827" }, paragraph: { spacing: { before: 240, after: 160 }, keepNext: true } },
        heading2: { run: { font: "Calibri", size: 28, bold: true, color: ACCENT }, paragraph: { spacing: { before: 280, after: 120 }, keepNext: true } },
        heading3: { run: { font: "Calibri", size: 22, bold: true, color: "111827" }, paragraph: { spacing: { before: 200, after: 80 }, keepNext: true } },
        hyperlink: { run: { color: ACCENT, underline: {} } },
      },
    },
    sections: [{
      properties: { titlePage: true, page: { size: { width: 11906, height: 16838 }, margin: { top: 1080, bottom: 1000, left: 1000, right: 1000 } } },
      headers: {
        first: new Header({ children: [] }),
        default: new Header({ children: [new Paragraph({
          tabStops: [{ type: TabStopType.RIGHT, position: 9906 }],
          children: [new TextRun({ text: m.title, size: 16, color: MUTED }), new TextRun({ text: `\t${draft ? ctx.P.out.draft : m.caseLabel}`, size: 16, color: draft ? RED : MUTED })],
        })] }),
      },
      footers: {
        first: new Footer({ children: [] }),
        default: new Footer({ children: [new Paragraph({
          tabStops: [{ type: TabStopType.RIGHT, position: 9906 }],
          children: [
            new TextRun({ text: `${footerLine}${m.caseLabel} · ${revisionLabel(m)} · ${ctx.P.out.confidential}`, size: 14, color: MUTED }),
            new TextRun({ children: ["\t", PageNumber.CURRENT, " / ", PageNumber.TOTAL_PAGES], size: 14, color: MUTED }),
          ],
        })] }),
      },
      children: [...titleBlock(m, true), ...(m.doc.content ?? []).flatMap((n) => block(n, ctx)), ...appendix(m)],
    }],
  });
  return Packer.toBuffer(document);
}
