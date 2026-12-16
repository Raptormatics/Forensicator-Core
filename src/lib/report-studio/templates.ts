/**
 * Built-in templates: each builds a first draft from the case's data, in the report's language,
 * and says what it included and why (the "scope" shown when the report is created). Reports
 * (incident, forensic, executive, technical, blank) and documents (intake form, chain of custody
 * record, evidence destruction certificate). The Executive summary and Technical report replace
 * the old generated PDFs.
 */
import type { CaseData } from "./case-data";
import { SOURCE_LABEL } from "./case-data";
import { buildLive, selectFindings, type FindingParams } from "./live-blocks";
import { bullets, doc, heading, live, para, placeholder, table, bold, pageBreak, type JNode } from "./doc";
import { phrases, type Lang, type Phrases } from "./i18n";

export type TemplateId = "incident" | "forensic" | "executive" | "technical" | "blank" | "intake" | "custody" | "destruction";
export type Scope = {
  included: { label: string; count: number }[];
  excluded: { label: string; count: number; reason: string }[];
  rules: string[];
};
type BuildOpts = { author: string; lang: Lang };
export type Template = { id: TemplateId; group: "report" | "document"; name: string; description: string;
  /** The sections of a first draft, for the Templates page. */
  outline: string[];
  build: (data: CaseData, opts: BuildOpts) => { doc: JNode; scope: Scope | null } };

const caseNo = (seq: number) => `CASE-${String(seq).padStart(4, "0")}`;
const day = (d: Date | null) => (d ? d.toISOString().slice(0, 10) : "—");

/** The finding selection a first draft uses, and its reasons (shown in the app: English). */
function findingScope(data: CaseData): { params: FindingParams; scope: Scope } {
  const inv = data.findings.filter((f) => f.source === "investigation");
  const triaged = inv.filter((f) => ["confirmed", "escalated", "resolved"].includes(f.status ?? ""));
  const onlyTriaged = triaged.length > 0;
  const params: FindingParams = { minRank: 3, onlyTriaged, group: true, limit: 200 };
  const chosen = selectFindings(data, params);
  const fp = data.findings.filter((f) => f.status === "false_positive").length;
  const untriaged = onlyTriaged ? inv.filter((f) => !["confirmed", "escalated", "resolved", "false_positive"].includes(f.status ?? "")).length : 0;
  const lowModule = data.findings.filter((f) => f.source !== "investigation" && f.rank < 3).length;
  const lowInv = onlyTriaged ? 0 : inv.filter((f) => f.rank < 3 && f.status !== "false_positive").length;
  const groups = new Set(chosen.map((f) => `${f.source}|${f.title}|${f.category}`)).size;
  const bySource = new Map<string, number>();
  for (const f of chosen) bySource.set(SOURCE_LABEL[f.source], (bySource.get(SOURCE_LABEL[f.source]) ?? 0) + 1);
  return {
    params,
    scope: {
      included: [
        ...[...bySource].map(([label, count]) => ({ label: `${label} findings`, count })),
        { label: "Timeline events (Notable and above)", count: data.timeline.filter((t) => t.severity === "Important" || t.severity === "Notable").length },
        { label: "Indicators of compromise", count: data.iocs.length },
        { label: "Evidence Store items", count: primaryEvidence(data).length },
        ...(derivedCount(data) ? [{ label: "Files extracted or collected from images (one summary row per image)", count: derivedCount(data) }] : []),
      ],
      excluded: [
        { label: "False positives", count: fp, reason: "marked false positive by an analyst" },
        ...(onlyTriaged ? [{ label: "Collector findings not triaged", count: untriaged, reason: "only confirmed, escalated and resolved findings are reported once any has been triaged" }] : []),
        { label: "Lower-severity findings", count: lowModule + lowInv, reason: "Interesting and Informational findings are left out of the first draft" },
        { label: "Repeated findings", count: Math.max(0, chosen.length - groups), reason: "the same finding and rule from one analysis is one row, with its hosts and total count" },
      ].filter((e) => e.count > 0),
      rules: [
        onlyTriaged
          ? "Collector findings: those an analyst confirmed, escalated or resolved, whatever their severity."
          : "Collector findings: none has been triaged yet, so Important and Notable ones are included.",
        "Host Artifacts, Log, PCAP and RAM findings: Important and Notable.",
        "False positives are never included.",
        "Every table can be refreshed, filtered or removed, and anything left out can be inserted from the case panel.",
      ],
    },
  };
}

function summaryText(data: CaseData, P: Phrases): string {
  const counted = data.findings.filter((f) => f.status !== "false_positive");
  const bySource = new Map<string, number>();
  for (const f of counted) bySource.set(SOURCE_LABEL[f.source], (bySource.get(SOURCE_LABEL[f.source]) ?? 0) + 1);
  return P.tpl.summary({
    caseNo: caseNo(data.case.caseSeq), title: data.case.title, analyses: data.analyses.length, hosts: data.hosts.length, opened: day(data.case.createdAt),
    findings: counted.length, parts: [...bySource].map(([s, n]) => P.tpl.fromSource(n, s)).join(", "), high: counted.filter((f) => f.rank >= 3).length,
    evidence: primaryEvidence(data).length, extracted: derivedCount(data), iocs: data.iocs.length,
  });
}

const primaryEvidence = (data: CaseData) => data.evidence.filter((e) => !e.derivedFromId && !e.reportOutput);
const derivedCount = (data: CaseData) => data.evidence.filter((e) => e.derivedFromId).length;

function caseFacts(data: CaseData, author: string, P: Phrases): JNode {
  const F = P.facts;
  return table(null, [
    [F.case, `${caseNo(data.case.caseSeq)} — ${data.case.title}`],
    [F.severityStatus, `${data.case.severity} / ${data.case.status}`],
    [F.opened, day(data.case.createdAt)],
    ...(data.case.closedAt ? [[F.closed, day(data.case.closedAt)]] : []),
    [F.hosts, data.hosts.join(", ") || "—"],
    [F.preparedBy, author],
    [F.reportDate, day(new Date())],
  ]);
}

const notesSection = (data: CaseData, P: Phrases): JNode[] =>
  data.notes.length ? [para(bold(P.facts.caseNotes)), bullets(data.notes.map((n) => `${day(n.createdAt)} — ${n.author}: ${n.content}`))] : [];

/** A form table: one label per row, the answer to fill in. */
const formRows = (labels: string[]): JNode => table(null, labels.map((l) => [l, ""]));
/** Signature table: a header row and one row per role. */
const signTable = (cols: string[], roles: string[]): JNode => table(cols, roles.map((r) => [r, ...cols.slice(1).map(() => "")]));

export const TEMPLATES: Template[] = [
  {
    id: "incident", group: "report", name: "Incident report",
    description: "What happened, when, what was affected, the evidence, and what to do: for the client or management.",
    outline: ["Case details", "1. Executive summary", "2. Background and scope (analyses performed)", "3. Timeline of events (Notable and above)", "4. Findings (Important and Notable, or triaged)", "5. Indicators of compromise", "6. Recommendations", "7. Conclusion", "Appendix A. Evidence register"],
    build: (data, { author, lang }) => {
      const P = phrases(lang); const T = P.tpl.incident;
      const { params, scope } = findingScope(data);
      return {
        scope,
        doc: doc(
          heading(1, T.title(data.case.title)),
          caseFacts(data, author, P),
          heading(2, T.s1),
          para(summaryText(data, P)),
          placeholder(T.s1ph),
          heading(2, T.s2),
          ...(data.case.description ? [para(data.case.description)] : [placeholder(T.s2ph)]),
          live(buildLive("analyses", {}, data, P.live.analysesPerformed, lang)),
          heading(2, T.s3),
          live(buildLive("timeline", { minRank: 3, limit: 200 }, data, P.live.keyEvents, lang)),
          heading(2, T.s4),
          live(buildLive("findings", params as Record<string, unknown>, data, undefined, lang)),
          placeholder(T.s4ph),
          heading(2, T.s5),
          live(buildLive("iocs", { limit: 500 }, data, undefined, lang)),
          heading(2, T.s6),
          placeholder(T.s6ph),
          heading(2, T.s7),
          placeholder(T.s7ph),
          pageBreak(),
          heading(2, T.appendix),
          live(buildLive("evidence", {}, data, undefined, lang)),
          ...notesSection(data, P),
        ),
      };
    },
  },
  {
    id: "forensic", group: "report", name: "Forensic examination report",
    description: "Evidence received, methods, examination and conclusions, with hashes and chain of custody: for legal or HR proceedings.",
    outline: ["Case details", "1. Instructions", "2. Evidence received (register with hashes and custody)", "3. Methodology (analyses performed)", "4. Examination and findings", "5. Timeline", "6. Conclusions", "7. Declaration"],
    build: (data, { author, lang }) => {
      const P = phrases(lang); const T = P.tpl.forensic;
      const { params, scope } = findingScope(data);
      return {
        scope,
        doc: doc(
          heading(1, T.title(data.case.title)),
          caseFacts(data, author, P),
          heading(2, T.s1),
          placeholder(T.s1ph),
          heading(2, T.s2),
          para(T.s2text),
          live(buildLive("evidence", {}, data, undefined, lang)),
          heading(2, T.s3),
          para(T.s3text),
          placeholder(T.s3ph),
          live(buildLive("analyses", {}, data, P.live.analysesPerformed, lang)),
          heading(2, T.s4),
          live(buildLive("findings", params as Record<string, unknown>, data, undefined, lang)),
          placeholder(T.s4ph),
          heading(2, T.s5),
          live(buildLive("timeline", { minRank: 3, limit: 300 }, data, undefined, lang)),
          heading(2, T.s6),
          placeholder(T.s6ph),
          heading(2, T.s7),
          para(T.declaration(author)),
        ),
      };
    },
  },
  {
    id: "executive", group: "report", name: "Executive summary",
    description: "A short overview for decision makers: summary, key figures, the most serious findings. Replaces the generated executive PDF.",
    outline: ["Case details", "Summary", "Key figures and findings by analysis", "Most serious findings", "Recommendations"],
    build: (data, { author, lang }) => {
      const P = phrases(lang); const T = P.tpl.executive;
      const { params, scope } = findingScope(data);
      const counted = data.findings.filter((f) => f.status !== "false_positive");
      return {
        scope,
        doc: doc(
          heading(1, T.title(data.case.title)),
          caseFacts(data, author, P),
          heading(2, T.summary),
          para(summaryText(data, P)),
          placeholder(T.summaryPh),
          heading(2, T.keyFigures),
          table(T.figures, [[
            String(counted.length), String(counted.filter((f) => f.severity === "Important").length), String(counted.filter((f) => f.severity === "Notable").length),
            String(primaryEvidence(data).length), String(data.iocs.length),
          ]]),
          live(buildLive("findingSummary", {}, data, undefined, lang)),
          heading(2, T.serious),
          live(buildLive("findings", { ...params, limit: 20 } as Record<string, unknown>, data, T.serious, lang)),
          heading(2, T.recommendations),
          placeholder(T.recommendationsPh),
          ...(data.case.tags.length ? [para(bold(P.facts.tags), data.case.tags.join(" · "))] : []),
        ),
      };
    },
  },
  {
    id: "technical", group: "report", name: "Technical report",
    description: "Every finding, indicator and timeline event, by analysis: for the technical team. Replaces the generated technical PDF.",
    outline: ["Case details", "Findings by analysis and severity", "Analyses performed", "Every finding", "Indicators of compromise", "Timeline", "Evidence register"],
    build: (data, { author, lang }) => {
      const P = phrases(lang); const T = P.tpl.technical;
      const sources = [...new Set(data.findings.map((f) => f.source))];
      return {
        scope: {
          included: [{ label: "All findings except false positives", count: data.findings.filter((f) => f.status !== "false_positive").length }, { label: "Timeline events", count: data.timeline.length }, { label: "Indicators", count: data.iocs.length }],
          excluded: [{ label: "False positives", count: data.findings.filter((f) => f.status === "false_positive").length, reason: "marked false positive by an analyst" }].filter((e) => e.count > 0),
          rules: ["The technical report includes every finding of every severity, by analysis."],
        },
        doc: doc(
          heading(1, T.title(data.case.title)),
          caseFacts(data, author, P),
          ...(data.case.description ? [para(data.case.description)] : []),
          live(buildLive("findingSummary", {}, data, undefined, lang)),
          live(buildLive("analyses", {}, data, undefined, lang)),
          ...sources.flatMap((s) => [heading(2, P.live.findingsOf(SOURCE_LABEL[s])), live(buildLive("findings", { sources: [s], minRank: 1, group: true, limit: 1000 }, data, P.live.findingsOf(SOURCE_LABEL[s]), lang))]),
          heading(2, T.iocs),
          live(buildLive("iocs", { limit: 2000 }, data, undefined, lang)),
          heading(2, T.timeline),
          live(buildLive("timeline", { minRank: 1, limit: 2000 }, data, undefined, lang)),
          heading(2, T.evidence),
          live(buildLive("evidence", {}, data, undefined, lang)),
          ...notesSection(data, P),
        ),
      };
    },
  },
  {
    id: "blank", group: "report", name: "Blank report", description: "A title and the case details; write the rest.",
    outline: ["Case details"],
    build: (data, { author, lang }) => ({ scope: null, doc: doc(heading(1, data.case.title), caseFacts(data, author, phrases(lang)), para()) }),
  },
  {
    id: "intake", group: "document", name: "Incident intake form",
    description: "How the incident was reported and what was known at the start: reporter, incident, affected systems, actions taken, contacts and authorization to investigate.",
    outline: ["Case details", "1. Report", "2. Incident", "3. Affected systems and people", "4. Initial indicators", "5. Actions already taken", "6. Contacts", "7. Authorization (signatures)"],
    build: (data, { author, lang }) => {
      const P = phrases(lang); const T = P.tpl.intake;
      return {
        scope: null,
        doc: doc(
          heading(1, T.title(data.case.title)),
          para(T.intro),
          caseFacts(data, author, P),
          heading(2, T.reported), formRows(T.reportedRows),
          heading(2, T.incident), formRows(T.incidentRows),
          ...(data.case.description ? [para(data.case.description)] : []),
          heading(2, T.affected), placeholder(T.affectedPh),
          heading(2, T.indicators), placeholder(T.indicatorsPh),
          heading(2, T.actions), placeholder(T.actionsPh),
          heading(2, T.contacts), signTable(T.contactCols, T.contactRoles),
          heading(2, T.ack), para(T.ackText), signTable(T.signCols, T.signRoles),
        ),
      };
    },
  },
  {
    id: "custody", group: "document", name: "Chain of custody record",
    description: "The case's evidence with its hashes, and every action recorded on it in the Evidence Store, with a table for transfers outside Forensicator.",
    outline: ["Case details", "1. Evidence (register with hashes)", "2. Custody log (every recorded action)", "3. Transfers outside Forensicator (signatures)"],
    build: (data, { author, lang }) => {
      const P = phrases(lang); const T = P.tpl.custody;
      return {
        scope: { included: [{ label: "Evidence Store items", count: primaryEvidence(data).length }, { label: "Custody events of those items", count: data.custody.length }], excluded: derivedCount(data) ? [{ label: "Files extracted from images", count: derivedCount(data), reason: "their custody is summarised by their image; insert the evidence register with all files to list them" }] : [], rules: [] },
        doc: doc(
          heading(1, T.title(data.case.title)),
          para(T.intro),
          caseFacts(data, author, P),
          heading(2, T.register), live(buildLive("evidence", {}, data, undefined, lang)),
          heading(2, T.log), para(T.logNote), live(buildLive("custody", {}, data, undefined, lang)),
          heading(2, T.sign), table(T.signCols, [T.signCols.map(() => ""), T.signCols.map(() => ""), T.signCols.map(() => "")]),
        ),
      };
    },
  },
  {
    id: "destruction", group: "document", name: "Evidence destruction certificate",
    description: "Certifies that the case's evidence was destroyed: the items with their hashes, how and when, and the signatures of who destroyed, witnessed and authorized it.",
    outline: ["Case details", "1. Evidence destroyed (register with hashes)", "2. Destruction (authorization, reason, method, date)", "3. Declaration and signatures"],
    build: (data, { author, lang }) => {
      const P = phrases(lang); const T = P.tpl.destruction;
      return {
        scope: null,
        doc: doc(
          heading(1, T.title(data.case.title)),
          para(T.intro),
          caseFacts(data, author, P),
          heading(2, T.items), para(T.itemsNote), live(buildLive("evidence", {}, data, undefined, lang)),
          heading(2, T.method), formRows(T.methodRows), placeholder(T.methodPh),
          heading(2, T.declaration), para(T.declarationText),
          signTable(T.signCols, T.signRoles),
        ),
      };
    },
  },
];

export const templateById = (id: string) => TEMPLATES.find((t) => t.id === id) ?? null;
