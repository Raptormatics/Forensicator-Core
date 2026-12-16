/**
 * Report Studio → one self-contained HTML file (for e-mail or a portal): inline styles, images as
 * data: URLs, contents and citations as in-page links. Also the masked preview, where each masked
 * replacement is highlighted. Everything from the report is escaped; only http(s)/mailto links
 * and data: images are kept.
 */
import type { CitationAttrs, JNode, LiveAttrs, Mark } from "./doc";
import { citeKey, citeNumbers, revisionLabel, type ExportModel } from "./export-model";
import { MARK_CLOSE, MARK_OPEN, stripMarks } from "./mask";
import { phrases, type Phrases } from "./i18n";

const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;")
  .replaceAll(MARK_OPEN, '<mark class="masked">').replaceAll(MARK_CLOSE, "</mark>");
const attr = (s: string) => stripMarks(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const safeHref = (h: unknown) => (typeof h === "string" && /^(https?:|mailto:)/i.test(stripMarks(h)) ? stripMarks(h) : null);
const safeImg = (s: unknown) => (typeof s === "string" && /^data:image\/(png|jpe?g|gif|webp);base64,[A-Za-z0-9+/=]+$/.test(s) ? s : null);

type Ctx = { cite: Map<string, number>; headingNo: number; headings: { id: string; level: number; text: string }[]; P: Phrases };

function inline(nodes: JNode[] | undefined, ctx: Ctx): string {
  return (nodes ?? []).map((n) => {
    if (n.type === "text") {
      let h = esc(n.text ?? "");
      for (const m of (n.marks ?? []) as Mark[]) {
        if (m.type === "bold") h = `<strong>${h}</strong>`;
        else if (m.type === "italic") h = `<em>${h}</em>`;
        else if (m.type === "underline") h = `<u>${h}</u>`;
        else if (m.type === "strike") h = `<s>${h}</s>`;
        else if (m.type === "code") h = `<code>${h}</code>`;
        else if (m.type === "link") { const href = safeHref(m.attrs?.href); if (href) h = `<a href="${attr(href)}" rel="noopener noreferrer">${h}</a>`; }
      }
      return h;
    }
    if (n.type === "hardBreak") return "<br>";
    if (n.type === "citation") {
      const a = n.attrs as unknown as CitationAttrs;
      const num = ctx.cite.get(citeKey(a));
      return `<strong>${esc(a.label)}</strong>${num ? ` <a class="cite" href="#cite-${num}">[${num}]</a>` : ""}`;
    }
    return "";
  }).join("");
}

function liveTable(a: LiveAttrs, P: Phrases): string {
  const note = a.total > a.rows.length ? P.out.showing(a.rows.length, a.total) : "";
  const table = a.rows.length
    ? `<table class="data"><thead><tr>${a.columns.map((c) => `<th>${esc(c)}</th>`).join("")}</tr></thead><tbody>${a.rows.map((r) => `<tr>${a.columns.map((_, i) => `<td>${esc(r.cells[i] ?? "")}</td>`).join("")}</tr>`).join("")}</tbody></table>`
    : `<p class="muted"><em>${esc(P.out.none)}</em></p>`;
  return `<div class="live"><p class="live-title">${esc(a.title)}</p>${table}<p class="note">${esc(note)}${esc(P.out.dataAsOf(a.refreshedAt.replace("T", " ").slice(0, 16)))}</p></div>`;
}

function block(n: JNode, ctx: Ctx): string {
  const kids = () => (n.content ?? []).map((c) => block(c, ctx)).join("");
  switch (n.type) {
    case "heading": {
      const level = Math.min(Math.max(Number(n.attrs?.level ?? 1), 1), 3);
      const id = `h-${++ctx.headingNo}`;
      const text = (n.content ?? []).map((c) => (c.type === "text" ? c.text ?? "" : c.type === "citation" ? (c.attrs as unknown as CitationAttrs).label : "")).join("");
      ctx.headings.push({ id, level, text });
      return `<h${level} id="${id}">${inline(n.content, ctx)}</h${level}>`;
    }
    case "paragraph": return `<p>${inline(n.content, ctx) || "&nbsp;"}</p>`;
    case "bulletList": return `<ul>${kids()}</ul>`;
    case "orderedList": return `<ol${Number(n.attrs?.start ?? 1) !== 1 ? ` start="${Number(n.attrs?.start)}"` : ""}>${kids()}</ol>`;
    case "listItem": return `<li>${kids()}</li>`;
    case "blockquote": return `<blockquote>${kids()}</blockquote>`;
    case "codeBlock": return `<pre><code>${esc((n.content ?? []).map((c) => c.text ?? "").join(""))}</code></pre>`;
    case "horizontalRule": return "<hr>";
    case "pageBreak": return `<div class="page-break"></div>`;
    case "image": {
      const src = safeImg(n.attrs?.src);
      return src ? `<p><img src="${src}" alt="${attr(String(n.attrs?.alt ?? ""))}"></p>` : "";
    }
    case "table":
      return `<table class="doc"><tbody>${(n.content ?? []).map((r) => `<tr>${(r.content ?? []).map((c) => {
        const tag = c.type === "tableHeader" ? "th" : "td";
        const span = `${Number(c.attrs?.colspan ?? 1) > 1 ? ` colspan="${Number(c.attrs?.colspan)}"` : ""}${Number(c.attrs?.rowspan ?? 1) > 1 ? ` rowspan="${Number(c.attrs?.rowspan)}"` : ""}`;
        return `<${tag}${span}>${(c.content ?? []).map((x) => block(x, ctx)).join("")}</${tag}>`;
      }).join("")}</tr>`).join("")}</tbody></table>`;
    case "liveBlock": return liveTable(n.attrs as unknown as LiveAttrs, ctx.P);
    default: return kids();
  }
}

const CSS = `
body{font:15px/1.55 -apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:#111827;background:#fff;margin:0}
.page{max-width:860px;margin:0 auto;padding:40px 48px}
.cover{border-bottom:1px solid #e5e7eb;padding-bottom:24px;margin-bottom:24px}
.cover img.logo{max-height:64px;max-width:240px;display:block;margin-bottom:32px}
.case{color:#0f766e;font-size:13px;margin:0 0 6px}
h1{font-size:28px;line-height:1.25;margin:0 0 12px}
h2{font-size:20px;color:#0f766e;margin:28px 0 8px}
h3{font-size:16px;margin:20px 0 6px}
.muted,.cover .by{color:#6b7280}
.draft{color:#b91c1c;font-weight:600}
nav.toc{border:1px solid #e5e7eb;border-radius:6px;padding:12px 18px;margin:0 0 28px}
nav.toc p{font-weight:600;margin:0 0 6px}
nav.toc ol{margin:0;padding-left:18px}
nav.toc li.l3{margin-left:16px;list-style:circle}
a{color:#0f766e}
a.cite{font-size:12px;text-decoration:none}
table{border-collapse:collapse;width:100%;margin:6px 0 14px}
th,td{border:1px solid #e5e7eb;padding:5px 8px;text-align:left;vertical-align:top}
th{background:#f3f4f6}
table.data{font-size:12px}
table.data td{overflow-wrap:anywhere}
.live-title{font-weight:600;margin:14px 0 4px}
.note{font-size:11px;color:#6b7280;margin:0 0 14px}
blockquote{border-left:3px solid #9ca3af;margin:0 0 12px;padding:2px 12px;color:#374151}
pre{background:#f3f4f6;padding:10px;overflow-x:auto;font-size:12px}
code{background:#f3f4f6;padding:0 3px;border-radius:3px;font-size:.9em}
img{max-width:100%}
hr{border:0;border-top:1px solid #d1d5db;margin:16px 0}
.page-break{break-after:page}
section.cited{border-top:1px solid #e5e7eb;margin-top:32px}
.cited .item{margin:10px 0}
.cited .num{color:#0f766e;font-weight:600}
.cited .kind{color:#6b7280;font-size:12px}
.cited .line{font-size:12px;color:#374151;font-family:ui-monospace,Consolas,monospace;overflow-wrap:anywhere}
footer{color:#6b7280;font-size:12px;border-top:1px solid #e5e7eb;margin-top:32px;padding-top:10px}
mark.masked{background:#fde68a;color:#111827;padding:0 2px;border-radius:2px}
@media print{.page{padding:0}}
`;

export function reportHtml(m: ExportModel): string {
  const P = phrases(m.lang);
  const ctx: Ctx = { cite: citeNumbers(m), headingNo: 0, headings: [], P };
  const body = (m.doc.content ?? []).map((n) => block(n, ctx)).join("\n");
  const toc = ctx.headings.filter((h) => h.level <= 3);
  const logo = m.brand?.logo ? `<img class="logo" alt="" src="data:image/${m.brand.logo.type === "jpg" ? "jpeg" : "png"};base64,${m.brand.logo.data.toString("base64")}">` : "";
  const cited = m.cited.length
    ? `<section class="cited"><h2 id="evidence-cited">${esc(P.out.evidenceCited)}</h2>${m.cited.map((c, i) => {
        const extra = m.citedDetail.get(citeKey(c));
        const lines = extra?.lines ?? (c.detail ? [c.detail] : []);
        return `<div class="item" id="cite-${i + 1}"><div><span class="num">[${i + 1}]</span> <strong>${esc(extra?.title ?? c.label)}</strong> <span class="kind">(${esc(P.citationKind[c.kind] ?? c.kind)})</span></div>${lines.map((l) => `<div class="line">${esc(l)}</div>`).join("")}</div>`;
      }).join("")}</section>`
    : "";
  const draft = m.status !== "final";
  return `<!DOCTYPE html>
<html lang="${m.lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="generator" content="Forensicator Report Studio">
<title>${attr(m.title)}</title><style>${CSS}</style></head>
<body><div class="page">
<header class="cover">${logo}<p class="case">${esc(m.caseLabel)}</p><h1>${esc(m.title)}</h1>
<p class="by">${esc(P.out.preparedBy(m.author))} · ${esc(m.date)} · ${esc(revisionLabel(m))}</p>${draft ? `<p class="draft">${esc(P.out.draftBanner)}</p>` : ""}</header>
${toc.length ? `<nav class="toc"><p>${esc(P.out.contents)}</p><ol>${toc.map((h) => `<li class="l${h.level}"><a href="#${h.id}">${esc(h.text)}</a></li>`).join("")}${cited ? `<li class="l1"><a href="#evidence-cited">${esc(P.out.evidenceCited)}</a></li>` : ""}</ol></nav>` : ""}
<main>
${body}
</main>
${cited}
<footer>${m.brand?.footer ? `${esc(m.brand.footer)} · ` : ""}${esc(m.caseLabel)} · ${esc(revisionLabel(m))} · ${esc(P.out.confidential)}</footer>
</div></body></html>
`;
}
