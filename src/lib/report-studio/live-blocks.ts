/**
 * Live blocks: tables of case data in a report. Each stores its query (params) and the rows
 * it showed when last refreshed, so a final report never changes under its reader.
 */
import type { CaseData, FindingSource, ReportFinding } from "./case-data";
import { SOURCE_LABEL } from "./case-data";
import { LIVE_TITLES, type LiveAttrs, type LiveKind, type LiveRow } from "./doc";

export type FindingParams = {
  sources?: FindingSource[];
  /** severityRank: 4 Important, 3 Notable, 2 Interesting, 1 Informational. */
  minRank?: number;
  /** Investigation findings: only those an analyst confirmed, escalated or resolved. */
  onlyTriaged?: boolean;
  /** Same title and rule from one analysis kind: one row with the hosts and the total count. */
  group?: boolean;
  limit?: number;
};

const TRIAGED = new Set(["confirmed", "escalated", "resolved"]);
const fmtDate = (d: Date | null) => (d ? d.toISOString().replace("T", " ").slice(0, 19) + " UTC" : "");
const fmtBytes = (n: bigint | number) => {
  let v = Number(n); const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v >= 100 || i === 0 ? v.toFixed(0) : v.toFixed(1)} ${u[i]}`;
};

export function selectFindings(data: CaseData, p: FindingParams): ReportFinding[] {
  return data.findings.filter((f) => {
    if (p.sources?.length && !p.sources.includes(f.source)) return false;
    if (f.status === "false_positive") return false;
    if (f.source === "investigation" && p.onlyTriaged && !TRIAGED.has(f.status ?? "")) return false;
    if (p.minRank && f.rank < p.minRank && !(f.source === "investigation" && p.onlyTriaged)) return false;
    return true;
  });
}

function findingRows(data: CaseData, p: FindingParams): { rows: LiveRow[]; total: number } {
  const list = selectFindings(data, p);
  if (p.group !== false) {
    const groups = new Map<string, { f: ReportFinding; hosts: Set<string>; count: number }>();
    for (const f of list) {
      const key = `${f.source}|${f.title}|${f.category}`;
      const g = groups.get(key) ?? { f, hosts: new Set<string>(), count: 0 };
      if (f.host) g.hosts.add(f.host);
      g.count += f.count;
      groups.set(key, g);
    }
    const rows = [...groups.values()].slice(0, p.limit ?? 200).map(({ f, hosts, count }) => ({
      cells: [SOURCE_LABEL[f.source], f.severity, f.title, f.category, [...hosts].join(", ") || "—", String(count)],
      ref: { kind: "finding" as const, id: f.id },
    }));
    return { rows, total: groups.size };
  }
  return {
    rows: list.slice(0, p.limit ?? 200).map((f) => ({ cells: [SOURCE_LABEL[f.source], f.severity, f.title, f.category, f.host ?? "—", String(f.count)], ref: { kind: "finding", id: f.id } })),
    total: list.length,
  };
}

export function buildLive(kind: LiveKind, params: Record<string, unknown>, data: CaseData, title?: string): LiveAttrs {
  const now = new Date().toISOString();
  const base = { kind, params, title: title ?? LIVE_TITLES[kind], refreshedAt: now };
  switch (kind) {
    case "findings": {
      const { rows, total } = findingRows(data, params as FindingParams);
      return { ...base, columns: ["Analysis", "Severity", "Finding", "Rule / category", "Hosts", "Count"], rows, total };
    }
    case "findingSummary": {
      const sources = [...new Set(data.findings.map((f) => f.source))];
      const levels = ["Important", "Notable", "Interesting", "Informational"];
      const rows = sources.map((s) => {
        const of = data.findings.filter((f) => f.source === s && f.status !== "false_positive");
        return { cells: [SOURCE_LABEL[s], ...levels.map((l) => String(of.filter((f) => f.severity === l).length)), String(of.length)] };
      });
      return { ...base, columns: ["Analysis", ...levels, "Total"], rows, total: rows.length };
    }
    case "timeline": {
      const minRank = Number(params.minRank ?? 1);
      const rank: Record<string, number> = { Important: 4, Notable: 3, Interesting: 2, Informational: 1 };
      const list = data.timeline.filter((t) => (rank[t.severity] ?? 1) >= minRank);
      const limit = Number(params.limit ?? 200);
      return { ...base, columns: ["Time (UTC)", "Severity", "Event", "Category", "Host"],
        rows: list.slice(0, limit).map((t) => ({ cells: [fmtDate(t.timestamp), t.severity, t.title, t.category, t.host ?? ""], ref: { kind: "timeline", id: t.id } })), total: list.length };
    }
    case "iocs": {
      const limit = Number(params.limit ?? 500);
      const types = params.types as string[] | undefined;
      const list = data.iocs.filter((i) => !types?.length || types.includes(i.type));
      return { ...base, columns: ["Type", "Value", "Seen in"], rows: list.slice(0, limit).map((i) => ({ cells: [i.type, i.value, i.sources.join(", ")] })), total: list.length };
    }
    case "evidence": {
      // Files extracted or collected from an image are listed under it as one summary row, unless
      // params.includeDerived: on a real case they number in the thousands and bury the evidence.
      const includeDerived = params.includeDerived === true;
      const itemRow = (e: CaseData["evidence"][number]): LiveRow => ({
        cells: [`${e.folder === "/" ? "" : e.folder}/${e.name}`, e.kind.replace(/_/g, " "), fmtBytes(e.sizeBytes), e.sha256 ?? "(hashing)",
          [e.hashStatus === "verified" ? "matches expected hash" : e.hashStatus === "mismatch" ? "DOES NOT match expected hash" : "hashed",
           e.imageVerify === "verified" ? "image data verified" : e.imageVerify === "mismatch" ? "image data MISMATCH" : null,
           e.storage === "linked" ? `linked from ${e.location ?? "a location"}` : null,
           includeDerived && e.derivedFrom ? `extracted from ${e.derivedFrom}` : null].filter(Boolean).join("; "),
          String(e.custodyEvents)],
        ref: { kind: "evidence", id: e.id },
      });
      const columns = ["Item", "Type", "Size", "SHA-256", "Verification", "Custody events"];
      if (includeDerived) return { ...base, columns, rows: data.evidence.map(itemRow), total: data.evidence.length };
      const children = new Map<string, CaseData["evidence"]>();
      for (const e of data.evidence) if (e.derivedFromId) children.set(e.derivedFromId, [...(children.get(e.derivedFromId) ?? []), e]);
      const rows: LiveRow[] = [];
      const known = new Set(data.evidence.map((e) => e.id));
      const summary = (list: CaseData["evidence"], from: string): LiveRow => ({
        cells: [`${list.length} file${list.length === 1 ? "" : "s"} extracted from ${from}`, "extracted files",
          fmtBytes(list.reduce((n, e) => n + Number(e.sizeBytes), 0)), "each file hashed",
          `${list.filter((e) => e.hashStatus === "mismatch").length ? "some DO NOT match expected hash; " : ""}listed in the Evidence Store`,
          String(list.reduce((n, e) => n + e.custodyEvents, 0))],
      });
      for (const e of data.evidence) {
        if (e.derivedFromId) continue;
        rows.push(itemRow(e));
        const kids = children.get(e.id);
        if (kids?.length) rows.push(summary(kids, e.name));
      }
      // Files whose image is no longer in the store.
      for (const [id, kids] of children) if (!known.has(id)) rows.push(summary(kids, kids[0].derivedFromImage ?? "an image no longer in the store"));
      return { ...base, columns, rows, total: rows.length };
    }
    case "analyses": {
      return { ...base, columns: ["Analysis", "Name", "Host", "Status", "Findings", "Added"],
        rows: data.analyses.map((a) => ({ cells: [a.kind, a.name, a.host ?? "", a.status, String(a.findings), fmtDate(a.createdAt)], ref: { kind: "analysis", id: a.id } })), total: data.analyses.length };
    }
  }
}
