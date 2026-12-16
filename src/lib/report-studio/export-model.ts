/**
 * What every export format renders: the report's content at one revision (or the working copy),
 * its citations in order with the "Evidence cited" detail, and the organisation's branding
 * (Enterprise letterhead: logo and footer line for PDF and HTML). Masking (mask.ts) runs on this
 * model, so every format is masked alike.
 */
import crypto from "crypto";
import { prisma } from "@/lib/db/prisma";
import { citationsOf, type CitationAttrs, type JNode } from "./doc";
import { currentContent } from "./access";
import type { MaskRule } from "./mask";
import { langOf, phrases, type Lang } from "./i18n";

export type CitedDetail = { title: string; lines: string[] };
export type Brand = { name: string; logo: { data: Buffer; type: "png" | "jpg" } | null; footer: string | null };

export type ExportModel = {
  doc: JNode;
  title: string;
  caseLabel: string;
  author: string;
  status: string;
  revision: number;
  /** The autosaved working copy (edits since revision `revision`), not a saved revision. */
  fromWorking: boolean;
  date: string;
  /** Inline citations in document order: [1], [2], … */
  cited: CitationAttrs[];
  /** Appendix detail per citation key ("evidence:<id>"): hashes, custody, where it is held. */
  citedDetail: Map<string, CitedDetail>;
  brand: Brand | null;
  /** The report's language: the wording exports add (contents, cover, appendix). */
  lang: Lang;
};

/** Revision wording for headers and footers: "Draft, revision 2 + edits". */
export function revisionLabel(m: ExportModel) {
  return phrases(m.lang).out.revision(m.status === "final", m.revision, m.fromWorking);
}

export const citeKey = (c: { kind: string; id: string }) => `${c.kind}:${c.id}`;
/** Citation key → its number in the appendix. */
export const citeNumbers = (m: ExportModel) => new Map(m.cited.map((c, i) => [citeKey(c), i + 1]));

const fmtBytes = (n: bigint) => { let v = Number(n); const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; } return `${v.toFixed(i ? 1 : 0)} ${u[i]}`; };

type ReportRow = { id: string; title: string; status: string; language?: string; latestRevision: number; workingContent: unknown; workingBase: number | null; createdById: string };
type CaseRow = { caseSeq: number };

/** want: a revision number, or null/"working" for what the editor has open. */
export async function loadExportModel(report: ReportRow, kase: CaseRow, want: string | null): Promise<ExportModel | { error: string; status: number }> {
  let content: unknown; let revision = report.latestRevision; let fromWorking = false;
  if (want && want !== "working") {
    const rev = await prisma.caseReportRevision.findUnique({ where: { reportId_number: { reportId: report.id, number: Number(want) || 0 } } });
    if (!rev) return { error: "Revision not found", status: 404 };
    content = rev.content; revision = rev.number;
  } else {
    const cur = await currentContent(report);
    content = cur.content; fromWorking = cur.fromWorking;
  }
  if (!content) return { error: "The report has no content yet.", status: 409 };
  const doc = content as JNode;
  const cited = citationsOf(doc);
  const lang = langOf(report.language);
  const O = phrases(lang).out;
  const K = phrases(lang).evidenceKind;

  const evidenceIds = cited.filter((c) => c.kind === "evidence").map((c) => c.id);
  const items = evidenceIds.length ? await prisma.evidenceItem.findMany({ where: { id: { in: evidenceIds } }, include: { location: { select: { name: true } } } }) : [];
  const custody = evidenceIds.length ? await prisma.evidenceCustodyEvent.groupBy({ by: ["itemId"], where: { itemId: { in: evidenceIds } }, _count: true, _min: { at: true } }) : [];
  const citedDetail = new Map<string, CitedDetail>();
  for (const it of items) {
    const c = custody.find((x) => x.itemId === it.id);
    citedDetail.set(`evidence:${it.id}`, {
      title: it.name,
      lines: [
        `${K[it.kind] ?? it.kind.replace(/_/g, " ")}, ${fmtBytes(it.sizeBytes)}, ${it.storage === "linked" ? O.linkedFromLoc(it.location?.name ?? "?", it.locationPath ?? "") : O.heldInStore}`,
        `SHA-256 ${it.sha256 ?? O.notHashed}`, `SHA-1 ${it.sha1 ?? "—"}   MD5 ${it.md5 ?? "—"}`,
        ...(it.expectedHash ? [O.expectedHash(it.expectedHash, it.hashStatus === "verified")] : []),
        O.custodyEvents(c?._count ?? 0, c?._min.at ? c._min.at.toISOString().slice(0, 10) : "—"),
      ],
    });
  }
  const author = await prisma.user.findUnique({ where: { id: report.createdById }, select: { name: true, email: true } });
  return {
    doc, title: report.title, caseLabel: `CASE-${String(kase.caseSeq).padStart(4, "0")}`,
    author: author?.name || author?.email || "", status: report.status, revision, fromWorking,
    date: new Date().toISOString().slice(0, 10), cited, citedDetail, brand: null, lang,
  };
}

export const EXPORT_FORMATS = {
  pdf: { ext: "pdf", type: "application/pdf", label: "PDF" },
  docx: { ext: "docx", type: "application/vnd.openxmlformats-officedocument.wordprocessingml.document", label: "Word" },
  html: { ext: "html", type: "text/html; charset=utf-8", label: "HTML" },
  md: { ext: "md", type: "text/markdown; charset=utf-8", label: "Markdown" },
} as const;
export type ExportFormat = keyof typeof EXPORT_FORMATS;

export function exportFileName(m: ExportModel, format: ExportFormat) {
  return `${m.caseLabel} ${m.title}`.replace(/[^\w .-]+/g, "_").slice(0, 120) + "." + EXPORT_FORMATS[format].ext;
}

// ── The masked-preview confirmation ───────────────────────────────────────────
// A masked export needs the token its preview returned: it binds the user, the report content
// and the exact rules, so what is exported is what the analyst reviewed. Valid for an hour.

const digest = (v: unknown) => crypto.createHash("sha256").update(JSON.stringify(v)).digest("hex");
const secret = () => process.env.NEXTAUTH_SECRET || "forensicator-report-mask";

function signed(parts: { userId: string; reportId: string; doc: JNode; revision: number; rules: MaskRule[] }, exp: number) {
  const rules = [...parts.rules].sort((a, b) => a.id.localeCompare(b.id)).map((r) => [r.id, r.find, r.replace, r.kind, r.caseSensitive]);
  return crypto.createHmac("sha256", secret()).update(JSON.stringify([parts.userId, parts.reportId, parts.revision, digest(parts.doc), rules, exp])).digest("hex");
}

export function previewToken(parts: { userId: string; reportId: string; doc: JNode; revision: number; rules: MaskRule[] }) {
  const exp = Date.now() + 60 * 60 * 1000;
  return `${exp}.${signed(parts, exp)}`;
}

export function previewTokenValid(token: string | null, parts: { userId: string; reportId: string; doc: JNode; revision: number; rules: MaskRule[] }) {
  const [e, sig] = (token ?? "").split(".");
  const exp = Number(e);
  if (!exp || !sig || exp < Date.now()) return false;
  const want = signed(parts, exp);
  return want.length === sig.length && crypto.timingSafeEqual(Buffer.from(want), Buffer.from(sig));
}
