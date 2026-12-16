/**
 * Built-in report templates: each builds a first draft from the case's data, and says what it
 * included and why (the "scope" shown when the report is created). The Executive summary and
 * Technical report replace the old generated PDFs (src/lib/reports/pdf-*.ts).
 */
import type { CaseData } from "./case-data";
import { SOURCE_LABEL } from "./case-data";
import { buildLive, selectFindings, type FindingParams } from "./live-blocks";
import { bullets, doc, heading, live, para, placeholder, table, bold, pageBreak, type JNode } from "./doc";

export type TemplateId = "incident" | "forensic" | "executive" | "technical" | "blank";
export type Scope = {
  included: { label: string; count: number }[];
  excluded: { label: string; count: number; reason: string }[];
  rules: string[];
};
export type Template = { id: TemplateId; name: string; description: string;
  /** The sections of a first draft, for the Templates page. */
  outline: string[];
  build: (data: CaseData, opts: { author: string }) => { doc: JNode; scope: Scope | null } };

const caseNo = (seq: number) => `CASE-${String(seq).padStart(4, "0")}`;
const day = (d: Date | null) => (d ? d.toISOString().slice(0, 10) : "—");

/** The finding selection a first draft uses, and its reasons. */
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

function summaryText(data: CaseData): string {
  const counted = data.findings.filter((f) => f.status !== "false_positive");
  const high = counted.filter((f) => f.rank >= 3).length;
  const bySource = new Map<string, number>();
  for (const f of counted) bySource.set(SOURCE_LABEL[f.source], (bySource.get(SOURCE_LABEL[f.source]) ?? 0) + 1);
  const parts = [...bySource].map(([s, n]) => `${n} from ${s}`).join(", ");
  return `Case ${caseNo(data.case.caseSeq)}, "${data.case.title}", covers ${data.analyses.length} analys${data.analyses.length === 1 ? "is" : "es"} ` +
    `across ${data.hosts.length} host${data.hosts.length === 1 ? "" : "s"}, opened ${day(data.case.createdAt)}. ` +
    `It surfaced ${counted.length} finding${counted.length === 1 ? "" : "s"}${parts ? ` (${parts})` : ""}, ${high} of them rated Important or Notable. ` +
    `${primaryEvidence(data).length} evidence item${primaryEvidence(data).length === 1 ? " is" : "s are"} held in the Evidence Store${derivedCount(data) ? `, with ${derivedCount(data)} file${derivedCount(data) === 1 ? "" : "s"} extracted from images,` : ""} and ${data.iocs.length} indicator${data.iocs.length === 1 ? " was" : "s were"} identified.`;
}

const primaryEvidence = (data: CaseData) => data.evidence.filter((e) => !e.derivedFromId);
const derivedCount = (data: CaseData) => data.evidence.length - primaryEvidence(data).length;

function caseFacts(data: CaseData, author: string): JNode {
  return table(null, [
    ["Case", `${caseNo(data.case.caseSeq)} — ${data.case.title}`],
    ["Severity / status", `${data.case.severity} / ${data.case.status}`],
    ["Opened", day(data.case.createdAt)],
    ...(data.case.closedAt ? [["Closed", day(data.case.closedAt)]] : []),
    ["Hosts", data.hosts.join(", ") || "—"],
    ["Prepared by", author],
    ["Report date", day(new Date())],
  ]);
}

const notesSection = (data: CaseData): JNode[] =>
  data.notes.length ? [para(bold("Case notes")), bullets(data.notes.map((n) => `${day(n.createdAt)} — ${n.author}: ${n.content}`))] : [];

export const TEMPLATES: Template[] = [
  {
    id: "incident", name: "Incident report",
    description: "What happened, when, what was affected, the evidence, and what to do: for the client or management.",
    outline: ["Case details", "1. Executive summary", "2. Background and scope (analyses performed)", "3. Timeline of events (Notable and above)", "4. Findings (Important and Notable, or triaged)", "5. Indicators of compromise", "6. Recommendations", "7. Conclusion", "Appendix A. Evidence register"],
    build: (data, { author }) => {
      const { params, scope } = findingScope(data);
      return {
        scope,
        doc: doc(
          heading(1, `Incident report: ${data.case.title}`),
          caseFacts(data, author),
          heading(2, "1. Executive summary"),
          para(summaryText(data)),
          placeholder("Summarise the incident, its impact and the main recommendation in plain language."),
          heading(2, "2. Background and scope"),
          ...(data.case.description ? [para(data.case.description)] : [placeholder("What was reported, by whom, and what the investigation was asked to establish.")]),
          live(buildLive("analyses", {}, data, "Analyses performed")),
          heading(2, "3. Timeline of events"),
          live(buildLive("timeline", { minRank: 3, limit: 200 }, data, "Key events")),
          heading(2, "4. Findings"),
          live(buildLive("findings", params as Record<string, unknown>, data)),
          placeholder("Explain what the findings mean: how the attacker got in, what they did, what was affected."),
          heading(2, "5. Indicators of compromise"),
          live(buildLive("iocs", { limit: 500 }, data)),
          heading(2, "6. Recommendations"),
          placeholder("Containment, eradication, recovery and lessons learned."),
          heading(2, "7. Conclusion"),
          placeholder("The answer to the questions in the scope."),
          pageBreak(),
          heading(2, "Appendix A. Evidence register"),
          live(buildLive("evidence", {}, data)),
          ...notesSection(data),
        ),
      };
    },
  },
  {
    id: "forensic", name: "Forensic examination report",
    description: "Evidence received, methods, examination and conclusions, with hashes and chain of custody: for legal or HR proceedings.",
    outline: ["Case details", "1. Instructions", "2. Evidence received (register with hashes and custody)", "3. Methodology (analyses performed)", "4. Examination and findings", "5. Timeline", "6. Conclusions", "7. Declaration"],
    build: (data, { author }) => {
      const { params, scope } = findingScope(data);
      return {
        scope,
        doc: doc(
          heading(1, `Forensic examination report: ${data.case.title}`),
          caseFacts(data, author),
          heading(2, "1. Instructions"),
          placeholder("Who instructed the examination, when, and the questions to be answered."),
          heading(2, "2. Evidence received"),
          para("The following items were received and held in Forensicator's Evidence Store. Each was hashed (SHA-256, SHA-1, MD5) on arrival and every action on it is recorded in its chain of custody."),
          live(buildLive("evidence", {}, data)),
          heading(2, "3. Methodology"),
          para("Disk images were examined read-only; where an image stores an acquisition hash, its data was verified against it. Files of interest were extracted with their location in the image recorded. Analyses were performed with Forensicator."),
          placeholder("Add the tools, versions and procedures relevant to this examination."),
          live(buildLive("analyses", {}, data, "Analyses performed")),
          heading(2, "4. Examination and findings"),
          live(buildLive("findings", params as Record<string, unknown>, data)),
          placeholder("Describe each relevant finding, citing the evidence it was found in."),
          heading(2, "5. Timeline"),
          live(buildLive("timeline", { minRank: 3, limit: 300 }, data)),
          heading(2, "6. Conclusions"),
          placeholder("Answer each question in the instructions, stating the level of confidence."),
          heading(2, "7. Declaration"),
          para(`I, ${author}, confirm that this report is accurate to the best of my knowledge and that the evidence was handled as recorded in its chain of custody.`),
        ),
      };
    },
  },
  {
    id: "executive", name: "Executive summary",
    description: "A short overview for decision makers: summary, key figures, the most serious findings. Replaces the generated executive PDF.",
    outline: ["Case details", "Summary", "Key figures and findings by analysis", "Most serious findings", "Recommendations"],
    build: (data, { author }) => {
      const { params, scope } = findingScope(data);
      const counted = data.findings.filter((f) => f.status !== "false_positive");
      return {
        scope,
        doc: doc(
          heading(1, `Executive summary: ${data.case.title}`),
          caseFacts(data, author),
          heading(2, "Summary"),
          para(summaryText(data)),
          placeholder("Add the business impact and the decisions needed."),
          heading(2, "Key figures"),
          table(["Findings", "Important", "Notable", "Evidence items", "Indicators"], [[
            String(counted.length), String(counted.filter((f) => f.severity === "Important").length), String(counted.filter((f) => f.severity === "Notable").length),
            String(primaryEvidence(data).length), String(data.iocs.length),
          ]]),
          live(buildLive("findingSummary", {}, data)),
          heading(2, "Most serious findings"),
          live(buildLive("findings", { ...params, limit: 20 } as Record<string, unknown>, data, "Most serious findings")),
          heading(2, "Recommendations"),
          placeholder("What should be done now."),
          ...(data.case.tags.length ? [para(bold("Tags: "), data.case.tags.join(" · "))] : []),
        ),
      };
    },
  },
  {
    id: "technical", name: "Technical report",
    description: "Every finding, indicator and timeline event, by analysis: for the technical team. Replaces the generated technical PDF.",
    outline: ["Case details", "Findings by analysis and severity", "Analyses performed", "Every finding", "Indicators of compromise", "Timeline", "Evidence register"],
    build: (data, { author }) => {
      const sources = [...new Set(data.findings.map((f) => f.source))];
      return {
        scope: {
          included: [{ label: "All findings except false positives", count: data.findings.filter((f) => f.status !== "false_positive").length }, { label: "Timeline events", count: data.timeline.length }, { label: "Indicators", count: data.iocs.length }],
          excluded: [{ label: "False positives", count: data.findings.filter((f) => f.status === "false_positive").length, reason: "marked false positive by an analyst" }].filter((e) => e.count > 0),
          rules: ["The technical report includes every finding of every severity, by analysis."],
        },
        doc: doc(
          heading(1, `Technical report: ${data.case.title}`),
          caseFacts(data, author),
          ...(data.case.description ? [para(data.case.description)] : []),
          live(buildLive("findingSummary", {}, data)),
          live(buildLive("analyses", {}, data)),
          ...sources.flatMap((s) => [heading(2, `${SOURCE_LABEL[s]} findings`), live(buildLive("findings", { sources: [s], minRank: 1, group: true, limit: 1000 }, data, `${SOURCE_LABEL[s]} findings`))]),
          heading(2, "Indicators of compromise"),
          live(buildLive("iocs", { limit: 2000 }, data)),
          heading(2, "Timeline"),
          live(buildLive("timeline", { minRank: 1, limit: 2000 }, data)),
          heading(2, "Evidence register"),
          live(buildLive("evidence", {}, data)),
          ...notesSection(data),
        ),
      };
    },
  },
  {
    id: "blank", name: "Blank report", description: "A title and the case details; write the rest.",
    outline: ["Case details"],
    build: (data, { author }) => ({ scope: null, doc: doc(heading(1, data.case.title), caseFacts(data, author), para()) }),
  },
];

export const templateById = (id: string) => TEMPLATES.find((t) => t.id === id) ?? null;
