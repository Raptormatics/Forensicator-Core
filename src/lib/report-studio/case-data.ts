/**
 * Everything a case report can draw on, normalised: findings from every analysis (with
 * whether they were triaged), the timeline, IOCs, the Evidence Store register and the
 * analyses themselves. Used to build first drafts, live blocks and citations.
 */
import { prisma } from "@/lib/db/prisma";
import { normalizeSeverity, severityRank } from "@/lib/severity";

export type FindingSource = "investigation" | "host" | "log" | "pcap" | "ram";
export const SOURCE_LABEL: Record<FindingSource, string> = {
  investigation: "Collector", host: "Host Artifacts", log: "Log Analysis", pcap: "PCAP Analysis", ram: "RAM Analysis",
};

export type ReportFinding = {
  id: string; source: FindingSource; title: string; category: string; severity: string; rank: number;
  summary: string | null; host: string | null; count: number; status: string | null; firstSeen: Date | null; lastSeen: Date | null;
  /** Where to open it in Forensicator. */
  href: string;
};
export type ReportTimelineEvent = { id: string; timestamp: Date; title: string; category: string; severity: string; host: string | null };
export type ReportIoc = { type: string; value: string; sources: string[] };
export type ReportEvidenceItem = {
  id: string; name: string; kind: string; folder: string; sizeBytes: bigint; sha256: string | null; md5: string | null; sha1: string | null;
  hashStatus: string; storage: string; location: string | null; notes: string | null; addedAt: Date; custodyEvents: number;
  imageVerify: string | null; derivedFrom: string | null;
  /** The image this file was extracted or collected from, when it was. */
  derivedFromId: string | null; derivedFromImage: string | null;
  /** A final report's PDF or Word file that Finalise stored: the case's output, not evidence. */
  reportOutput: boolean;
};
export type ReportAnalysis = { kind: string; id: string; name: string; host: string | null; status: string; findings: number; createdAt: Date; href: string };

export type CaseData = {
  case: { id: string; caseSeq: number; title: string; description: string | null; status: string; severity: string; tags: string[]; createdAt: Date; closedAt: Date | null; closureSummary: string | null; closureDisposition: string | null };
  notes: { content: string; createdAt: Date; author: string }[];
  findings: ReportFinding[];
  timeline: ReportTimelineEvent[];
  iocs: ReportIoc[];
  evidence: ReportEvidenceItem[];
  analyses: ReportAnalysis[];
  hosts: string[];
  /** Custody log of the evidence itself (not files extracted from images), oldest first. */
  custody: ReportCustodyEvent[];
};
export type ReportCustodyEvent = { id: string; itemId: string; item: string; at: Date; action: string; by: string | null; details: string };

const s = (v: unknown) => (typeof v === "string" && v ? v : null);

export async function loadCaseData(caseId: string): Promise<CaseData> {
  const kase = await prisma.case.findUniqueOrThrow({ where: { id: caseId } });
  const k = kase as unknown as Record<string, unknown>;

  const [notes, investigations, hostUploads, logUploads, pcapUploads, ramUploads, items, folders] = await Promise.all([
    prisma.caseNote.findMany({ where: { caseId }, orderBy: { createdAt: "asc" }, include: { author: { select: { name: true, email: true } } } }),
    prisma.investigation.findMany({
      where: { caseId },
      include: {
        findings: { select: { id: true, findingType: true, category: true, severity: true, aiSummary: true, hostName: true, workflowStatus: true, evidenceCount: true, createdAt: true } },
        timelineEvents: { orderBy: { timestamp: "asc" }, take: 2000, select: { id: true, timestamp: true, title: true, category: true, severity: true } },
        evidence: { select: { ip: true, url: true, hash: true, domain: true }, take: 5000 },
      },
    }),
    prisma.windowsArtifactUpload.findMany({
      where: { caseId, archivedAt: null },
      include: { files: { select: { findings: { select: { id: true, title: true, description: true, severity: true, matchCount: true, firstSeen: true, lastSeen: true, rule: { select: { name: true } } } } } } },
    }),
    prisma.logUpload.findMany({ where: { caseId }, include: { findings: { include: { rule: { select: { name: true } } } }, iocs: { take: 2000 } } }),
    prisma.pcapUpload.findMany({ where: { caseId }, include: { findings: { include: { rule: { select: { name: true } } } }, iocs: { take: 2000 } } }),
    prisma.ramUpload.findMany({ where: { caseId }, include: { findings: { include: { rule: { select: { name: true } } } }, iocs: { take: 2000 } } }),
    prisma.evidenceItem.findMany({ where: { caseId }, orderBy: { createdAt: "asc" }, include: { location: { select: { name: true } } } }),
    prisma.evidenceFolder.findMany({ where: { caseId }, select: { id: true, name: true, parentId: true } }),
  ]);

  const findings: ReportFinding[] = [];
  const push = (f: Omit<ReportFinding, "rank" | "severity"> & { severity: string }) =>
    findings.push({ ...f, severity: normalizeSeverity(f.severity), rank: severityRank(f.severity) });
  for (const inv of investigations) {
    for (const f of inv.findings) {
      push({ id: f.id, source: "investigation", title: f.findingType, category: f.category, severity: f.severity, summary: f.aiSummary, host: f.hostName ?? inv.hostname,
        count: 1, status: f.workflowStatus, firstSeen: f.createdAt, lastSeen: null, href: `/investigations/${inv.id}` });
    }
  }
  for (const u of hostUploads) for (const file of u.files) for (const f of file.findings) {
    push({ id: f.id, source: "host", title: f.title, category: f.rule?.name ?? "Host Artifacts rule", severity: f.severity, summary: f.description, host: u.hostname,
      count: f.matchCount, status: null, firstSeen: f.firstSeen, lastSeen: f.lastSeen, href: `/host-artifacts/${u.id}` });
  }
  for (const [source, list, base] of [["log", logUploads, "/log-analysis/"], ["pcap", pcapUploads, "/pcap-analysis/"], ["ram", ramUploads, "/ram-analysis/"]] as const) {
    for (const u of list as Array<{ id: string; hostname: string | null; findings: Array<{ id: string; title: string; description: string | null; severity: string; firstSeen: Date | null; lastSeen: Date | null; rule: { name: string } | null } & Record<string, unknown>> }>) {
      for (const f of u.findings) {
        const count = (typeof f.eventCount === "number" ? f.eventCount : typeof f.matchCount === "number" ? f.matchCount : 1) as number;
        push({ id: f.id, source, title: f.title, category: f.rule?.name ?? "Rule", severity: f.severity, summary: f.description, host: u.hostname,
          count, status: null, firstSeen: f.firstSeen, lastSeen: f.lastSeen, href: `${base}${u.id}` });
      }
    }
  }
  findings.sort((a, b) => b.rank - a.rank || b.count - a.count);

  const timeline: ReportTimelineEvent[] = investigations
    .flatMap((i) => i.timelineEvents.map((t) => ({ ...t, severity: normalizeSeverity(t.severity), host: i.hostname })))
    .sort((a, b) => a.timestamp.getTime() - b.timestamp.getTime());

  const iocMap = new Map<string, ReportIoc>();
  const addIoc = (type: string, value: string | null, source: string) => {
    if (!value) return;
    const key = `${type}:${value.toLowerCase()}`;
    const cur = iocMap.get(key) ?? { type, value, sources: [] };
    if (!cur.sources.includes(source)) cur.sources.push(source);
    iocMap.set(key, cur);
  };
  for (const inv of investigations) for (const e of inv.evidence) {
    addIoc("ip", e.ip, "Collector"); addIoc("hash", e.hash, "Collector"); addIoc("url", e.url, "Collector"); addIoc("domain", e.domain, "Collector");
  }
  for (const u of logUploads) for (const i of u.iocs) addIoc(i.type, i.value, "Log Analysis");
  for (const u of pcapUploads) for (const i of u.iocs) addIoc(i.type, i.value, "PCAP Analysis");
  for (const u of ramUploads) for (const i of u.iocs) addIoc(i.type, i.value, "RAM Analysis");

  const folderPath = new Map<string, string>();
  const byId = new Map(folders.map((f) => [f.id, f]));
  const pathOf = (id: string | null): string => {
    if (!id) return "/";
    if (folderPath.has(id)) return folderPath.get(id)!;
    const f = byId.get(id);
    const p = f ? `${pathOf(f.parentId) === "/" ? "" : pathOf(f.parentId)}/${f.name}` : "/";
    folderPath.set(id, p);
    return p;
  };
  const primaryIds = items.filter((i) => !i.derivedFromId).map((i) => i.id);
  const outputIds = new Set((primaryIds.length ? await prisma.caseReportExport.findMany({ where: { evidenceItemId: { in: primaryIds } }, select: { evidenceItemId: true } }) : []).map((e) => e.evidenceItemId));
  const custodyRows = primaryIds.length
    ? await prisma.evidenceCustodyEvent.findMany({ where: { itemId: { in: primaryIds.filter((id) => !outputIds.has(id)) } }, orderBy: { at: "asc" }, take: 5000 })
    : [];
  const itemName = new Map(items.map((i) => [i.id, `${pathOf(i.folderId) === "/" ? "" : pathOf(i.folderId)}/${i.name}`]));
  const brief = (d: unknown): string => {
    if (!d || typeof d !== "object") return "";
    return Object.entries(d as Record<string, unknown>)
      .filter(([k, v]) => v !== null && v !== undefined && v !== "" && !["sha1", "md5", "storageSource", "deduplicated", "reportId"].includes(k))
      .map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : String(v)}`).join("; ").slice(0, 300);
  };
  const custodyLog = custodyRows.map((c) => ({ id: c.id, itemId: c.itemId, item: itemName.get(c.itemId) ?? "", at: c.at, action: c.action, by: c.actorEmail, details: brief(c.details) }));
  const outputs = items.length
    ? new Set((await prisma.caseReportExport.findMany({ where: { evidenceItemId: { in: items.map((i) => i.id) } }, select: { evidenceItemId: true } })).map((e) => e.evidenceItemId))
    : new Set<string | null>();
  const custodyCounts = items.length
    ? await prisma.evidenceCustodyEvent.groupBy({ by: ["itemId"], where: { itemId: { in: items.map((i) => i.id) } }, _count: true })
    : [];
  const custody = new Map(custodyCounts.map((c) => [c.itemId, c._count]));
  const evidence: ReportEvidenceItem[] = items.map((i) => ({
    id: i.id, name: i.name, kind: i.kind, folder: pathOf(i.folderId), sizeBytes: i.sizeBytes, sha256: i.sha256, md5: i.md5, sha1: i.sha1,
    hashStatus: i.hashStatus, storage: i.storage, location: i.location?.name ?? null, notes: i.notes, addedAt: i.createdAt,
    custodyEvents: custody.get(i.id) ?? 0, imageVerify: (i.imageVerify as { status?: string } | null)?.status ?? null,
    derivedFrom: i.derivedFrom ? `${(i.derivedFrom as { imageName?: string }).imageName ?? "image"} ${(i.derivedFrom as { path?: string }).path ?? ""}` : null,
    derivedFromId: i.derivedFromId ?? null,
    derivedFromImage: (i.derivedFrom as { imageName?: string } | null)?.imageName ?? null,
    reportOutput: outputs.has(i.id),
  }));

  const analyses: ReportAnalysis[] = [
    ...investigations.map((i) => ({ kind: "Collector investigation", id: i.id, name: i.title, host: i.hostname, status: i.status, findings: i.findings.length, createdAt: i.createdAt, href: `/investigations/${i.id}` })),
    ...hostUploads.map((u) => ({ kind: "Host Artifacts", id: u.id, name: u.hostname ?? "Collection", host: u.hostname, status: "processed", findings: u.findingCount, createdAt: u.createdAt, href: `/host-artifacts/${u.id}` })),
    ...logUploads.map((u) => ({ kind: "Log Analysis", id: u.id, name: u.filename, host: u.hostname, status: u.status, findings: u.findings.length, createdAt: u.createdAt, href: `/log-analysis/${u.id}` })),
    ...pcapUploads.map((u) => ({ kind: "PCAP Analysis", id: u.id, name: u.filename, host: u.hostname, status: u.status, findings: u.findings.length, createdAt: u.createdAt, href: `/pcap-analysis/${u.id}` })),
    ...ramUploads.map((u) => ({ kind: "RAM Analysis", id: u.id, name: u.filename, host: u.hostname, status: u.status, findings: u.findings.length, createdAt: u.createdAt, href: `/ram-analysis/${u.id}` })),
  ].sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime());

  const hosts = [...new Set([...investigations.map((i) => i.hostname), ...hostUploads.map((u) => u.hostname), ...logUploads.map((u) => u.hostname), ...pcapUploads.map((u) => u.hostname), ...ramUploads.map((u) => u.hostname)].filter((h): h is string => !!h))];

  return {
    case: {
      id: kase.id, caseSeq: kase.caseSeq, title: kase.title, description: kase.description, status: kase.status, severity: kase.severity,
      tags: kase.tags, createdAt: kase.createdAt, closedAt: (k.closedAt as Date | null) ?? null,
      closureSummary: s(k.closureSummary), closureDisposition: s(k.closureDisposition),
    },
    notes: notes.map((n) => ({ content: n.content, createdAt: n.createdAt, author: n.author?.name || n.author?.email || "" })),
    findings, timeline, iocs: [...iocMap.values()], evidence, analyses, hosts, custody: custodyLog,
  };
}
