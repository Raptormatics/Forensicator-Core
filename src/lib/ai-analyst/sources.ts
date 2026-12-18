/**
 * AI Analyst context sources: what a case holds (the manifest the planner sees) and the read-only
 * tools the source agents run. The model never queries the database: it asks for a source with
 * filters, and these functions run bounded, case-scoped queries and hand back numbered lines.
 *
 * Every row given to the model gets a short citation id ([L3] a log event, [P2] a RAM process…)
 * recorded in a RefBook, so the answer's citations can be checked and turned into links; ids the
 * model makes up are dropped.
 */
import { prisma } from "@/lib/db/prisma";
import { loadCaseData, SOURCE_LABEL, type CaseData } from "@/lib/report-studio/case-data";
import { severityRank } from "@/lib/severity";

export type SourceId = "findings" | "timeline" | "iocs" | "notes" | "logs" | "ram" | "pcap" | "host";

export const SOURCE_IDS: SourceId[] = ["findings", "timeline", "iocs", "notes", "logs", "ram", "pcap", "host"];

export const SOURCE_INFO: Record<SourceId, { label: string; description: string; kinds?: string[] }> = {
  findings: { label: "Findings", description: "Findings from every analysis: collector, Host Artifacts, Log, PCAP and RAM rules." },
  timeline: { label: "Timeline", description: "The collector's timeline events." },
  iocs: { label: "Indicators", description: "IPs, domains, URLs and hashes seen in the case." },
  notes: { label: "Case notes", description: "Analysts' notes on the case." },
  logs: { label: "Log events", description: "Parsed log events: source app, users, processes, command lines, addresses." },
  ram: { label: "RAM", description: "Processes and network connections from memory images.", kinds: ["processes", "connections"] },
  pcap: { label: "PCAP", description: "Network conversations and DNS queries from captures.", kinds: ["conversations", "dns"] },
  host: { label: "Host artifacts", description: "Execution and persistence artifacts: Prefetch, autoruns, Amcache, Shimcache, BAM.", kinds: ["autoruns", "prefetch", "amcache", "shimcache", "bam"] },
};

/** What the planner may ask a source for. Every field is optional; unknown ones are ignored. */
export type Filters = {
  kind?: string;
  host?: string;
  /** Free text matched against the main text fields of the source. */
  text?: string;
  ip?: string;
  user?: string;
  process?: string;
  /** ISO times (UTC). */
  from?: string;
  to?: string;
  /** Important | Notable | Interesting | Informational (findings, timeline). */
  minSeverity?: string;
  limit?: number;
};

export const FILTER_KEYS = ["kind", "host", "text", "ip", "user", "process", "from", "to", "minSeverity", "limit"] as const;

export type Citation = { kind: string; id: string; label: string; detail: string | null; href: string | null };

/** Citation ids for one answer: one prefix per kind of record, the same record keeps its id. */
export class RefBook {
  readonly refs = new Map<string, Citation>();
  private byRecord = new Map<string, string>();
  private counters = new Map<string, number>();
  add(prefix: string, c: Citation): string {
    const key = `${c.kind}:${c.id}`;
    const have = this.byRecord.get(key);
    if (have) return have;
    const n = (this.counters.get(prefix) ?? 0) + 1;
    this.counters.set(prefix, n);
    const id = `${prefix}${n}`;
    this.refs.set(id, c);
    this.byRecord.set(key, id);
    return id;
  }
  toJSON(): Record<string, Citation> { return Object.fromEntries(this.refs); }
}

/** Per-run state: the case's normalised data is loaded once, when a step first needs it. */
export class CaseContext {
  private data: Promise<CaseData> | null = null;
  constructor(readonly caseId: string) {}
  caseData(): Promise<CaseData> { return (this.data ??= loadCaseData(this.caseId)); }
}

export type SourceManifest = { id: SourceId; label: string; available: boolean; count: number; summary: string };
export type Manifest = { caseTitle: string; caseRef: string; hosts: string[]; sources: SourceManifest[] };

const day = (d: Date | null | undefined) => (d ? d.toISOString().slice(0, 19).replace("T", " ") : "?");
const clip = (s: string | null | undefined, n: number) => { const t = (s ?? "").replace(/\s+/g, " ").trim(); return t.length > n ? t.slice(0, n) + "…" : t; };
const ci = (v: string) => ({ contains: v, mode: "insensitive" as const });
const date = (v: string | undefined) => { if (!v) return undefined; const d = new Date(v); return Number.isNaN(d.getTime()) ? undefined : d; };
const range = (f: Filters) => { const gte = date(f.from), lte = date(f.to); return gte || lte ? { ...(gte ? { gte } : {}), ...(lte ? { lte } : {}) } : undefined; };
const rankOf: Record<string, number> = { important: 4, notable: 3, interesting: 2, informational: 1 };

/** Limits on rows one step may hand the model (the planner may ask for fewer). */
export const MAX_ROWS = 60;
const limitOf = (f: Filters, def = 40) => Math.max(1, Math.min(MAX_ROWS, Number.isFinite(Number(f.limit)) && Number(f.limit) > 0 ? Math.floor(Number(f.limit)) : def));

async function uploads(caseId: string) {
  const live = { caseId, archivedAt: null };
  const [log, ram, pcap, host] = await Promise.all([
    prisma.logUpload.findMany({ where: live, select: { id: true, hostname: true, filename: true } }),
    prisma.ramUpload.findMany({ where: live, select: { id: true, hostname: true, filename: true } }),
    prisma.pcapUpload.findMany({ where: live, select: { id: true, hostname: true, filename: true } }),
    prisma.windowsArtifactUpload.findMany({ where: live, select: { id: true, hostname: true } }),
  ]);
  return { log, ram, pcap, host };
}
type Uploads = Awaited<ReturnType<typeof uploads>>;
/** Uploads of a host; those with no host recorded are kept, as they may be of it. */
const byHost = <T extends { hostname: string | null }>(list: T[], host?: string) =>
  host ? list.filter((u) => !u.hostname || u.hostname.toLowerCase().includes(host.toLowerCase())) : list;

/** What the case holds, per source: shown as the context chips and given to the planner. */
export async function caseManifest(ctx: CaseContext): Promise<Manifest> {
  const [data, up] = await Promise.all([ctx.caseData(), uploads(ctx.caseId)]);
  const logIds = up.log.map((u) => u.id), ramIds = up.ram.map((u) => u.id), pcapIds = up.pcap.map((u) => u.id), hostIds = up.host.map((u) => u.id);
  const hostFile = { file: { uploadId: { in: hostIds } } };
  const [logCount, logApps, logSpan, procs, conns, convs, dns, autoruns, prefetch, amcache, shimcache, bam] = await Promise.all([
    logIds.length ? prisma.logEvent.count({ where: { uploadId: { in: logIds } } }) : 0,
    logIds.length ? prisma.logEvent.groupBy({ by: ["sourceApp"], where: { uploadId: { in: logIds } }, _count: true, orderBy: { _count: { sourceApp: "desc" } }, take: 8 }) : [],
    logIds.length ? prisma.logEvent.aggregate({ where: { uploadId: { in: logIds } }, _min: { timestamp: true }, _max: { timestamp: true } }) : null,
    ramIds.length ? prisma.ramProcess.count({ where: { uploadId: { in: ramIds } } }) : 0,
    ramIds.length ? prisma.ramNetworkConnection.count({ where: { uploadId: { in: ramIds } } }) : 0,
    pcapIds.length ? prisma.pcapConversation.count({ where: { uploadId: { in: pcapIds } } }) : 0,
    pcapIds.length ? prisma.pcapDnsQuery.count({ where: { uploadId: { in: pcapIds } } }) : 0,
    hostIds.length ? prisma.autorunEntry.count({ where: hostFile }) : 0,
    hostIds.length ? prisma.prefetchEntry.count({ where: hostFile }) : 0,
    hostIds.length ? prisma.amcacheEntry.count({ where: hostFile }) : 0,
    hostIds.length ? prisma.shimcacheEntry.count({ where: hostFile }) : 0,
    hostIds.length ? prisma.bamEntry.count({ where: hostFile }) : 0,
  ]);
  const sev = (list: { severity: string }[]) => {
    const c: Record<string, number> = {};
    for (const x of list) c[x.severity] = (c[x.severity] ?? 0) + 1;
    return ["Important", "Notable", "Interesting", "Informational"].filter((s) => c[s]).map((s) => `${c[s]} ${s}`).join(", ");
  };
  const findings = data.findings.filter((f) => f.status !== "false_positive");
  const bySource = Object.entries(findings.reduce<Record<string, number>>((a, f) => ((a[SOURCE_LABEL[f.source]] = (a[SOURCE_LABEL[f.source]] ?? 0) + 1), a), {})).map(([k, v]) => `${v} ${k}`).join(", ");
  const hostTotal = autoruns + prefetch + amcache + shimcache + bam;
  const m = (id: SourceId, count: number, summary: string): SourceManifest => ({ id, label: SOURCE_INFO[id].label, available: count > 0, count, summary });
  const tl = data.timeline;
  return {
    caseTitle: data.case.title,
    caseRef: `CASE-${String(data.case.caseSeq).padStart(4, "0")}`,
    hosts: data.hosts,
    sources: [
      m("findings", findings.length, findings.length ? `${sev(findings)} (${bySource})` : ""),
      m("timeline", tl.length, tl.length ? `${day(tl[0].timestamp)} to ${day(tl[tl.length - 1].timestamp)} UTC, ${sev(tl)}` : ""),
      m("iocs", data.iocs.length, data.iocs.length ? Object.entries(data.iocs.reduce<Record<string, number>>((a, i) => ((a[i.type] = (a[i.type] ?? 0) + 1), a), {})).map(([k, v]) => `${v} ${k}`).join(", ") : ""),
      m("notes", data.notes.length, data.notes.length ? `${data.notes.length} notes` : ""),
      m("logs", logCount, logCount ? `${up.log.length} uploads; apps ${logApps.map((a) => `${a.sourceApp} (${a._count})`).join(", ")}; ${day(logSpan?._min.timestamp)} to ${day(logSpan?._max.timestamp)} UTC` : ""),
      m("ram", procs + conns, procs + conns ? `${up.ram.length} images: ${procs} processes, ${conns} connections` : ""),
      m("pcap", convs + dns, convs + dns ? `${up.pcap.length} captures: ${convs} conversations, ${dns} DNS names` : ""),
      m("host", hostTotal, hostTotal ? `${up.host.length} collections: ${autoruns} autoruns, ${prefetch} Prefetch, ${amcache} Amcache, ${shimcache} Shimcache, ${bam} BAM` : ""),
    ],
  };
}

export function manifestText(m: Manifest, selected: SourceId[]): string {
  const lines = [`CASE ${m.caseRef} "${m.caseTitle}". Hosts: ${m.hosts.join(", ") || "none recorded"}.`, "SOURCES YOU MAY USE:"];
  for (const s of m.sources.filter((s) => selected.includes(s.id))) {
    const kinds = SOURCE_INFO[s.id].kinds;
    lines.push(`- ${s.id}: ${s.available ? s.summary : "empty"}${kinds ? ` (kind: ${kinds.join(" | ")})` : ""}`);
  }
  return lines.join("\n");
}

export type StepResult = { label: string; lines: string[]; rows: number; total: number | null; note?: string };

/** Runs one planned step: bounded rows from one source, each line starting with its citation id. */
export async function retrieve(ctx: CaseContext, source: SourceId, f: Filters, book: RefBook): Promise<StepResult> {
  const limit = limitOf(f);
  switch (source) {
    case "findings": {
      const data = await ctx.caseData();
      const min = rankOf[(f.minSeverity ?? "").toLowerCase()] ?? 0;
      const t = (f.text ?? "").toLowerCase();
      const from = date(f.from), to = date(f.to);
      const inEvidence = t ? await findingsMentioning(ctx.caseId, f.text!) : new Set<string>();
      const all = data.findings.filter((x) => x.status !== "false_positive"
        && (!min || x.rank >= min)
        && (!f.host || (x.host ?? "").toLowerCase().includes(f.host.toLowerCase()))
        && (!f.kind || !(f.kind in SOURCE_LABEL) || x.source === f.kind)
        && (!t || inEvidence.has(x.id) || `${x.title} ${x.category} ${x.summary ?? ""}`.toLowerCase().includes(t))
        // A collector finding's date is when it was imported, not when it happened: never filtered on.
        && (x.source === "investigation" || ((!from || !x.firstSeen || x.firstSeen >= from) && (!to || !x.firstSeen || x.firstSeen <= to))));
      const shown = all.slice(0, limit);
      // Collector findings carry their evidence in Finding.data: give the model a digest of it
      // (more evidence rows per finding when fewer findings are shown).
      const digest = await findingDigests(shown.filter((x) => x.source === "investigation").map((x) => x.id), shown.length <= 15 ? 5 : 2);
      const lines = shown.map((x) => {
        const id = book.add("F", { kind: "finding", id: x.id, label: x.title, detail: `${SOURCE_LABEL[x.source]} · ${x.severity}${x.host ? ` · ${x.host}` : ""}`, href: x.href });
        return `[${id}] ${x.severity} | ${SOURCE_LABEL[x.source]} | ${x.title} | ${x.category}${x.host ? ` | host ${x.host}` : ""}${x.count > 1 ? ` | ${x.count}x` : ""}${x.firstSeen ? ` | ${x.source === "investigation" ? "recorded" : "first"} ${day(x.firstSeen)}` : ""}${x.lastSeen ? ` | last ${day(x.lastSeen)}` : ""}${x.status ? ` | ${x.status}` : ""}${x.summary ? ` | ${clip(x.summary, 260)}` : ""}${digest.get(x.id) ?? ""}`;
      });
      return { label: "Findings", lines, rows: lines.length, total: all.length };
    }
    case "timeline": {
      const data = await ctx.caseData();
      const min = rankOf[(f.minSeverity ?? "").toLowerCase()] ?? 0;
      const t = (f.text ?? "").toLowerCase();
      const from = date(f.from), to = date(f.to);
      const all = data.timeline.filter((x) => (!min || severityRank(x.severity) >= min)
        && (!f.host || (x.host ?? "").toLowerCase().includes(f.host.toLowerCase()))
        && (!t || `${x.title} ${x.category}`.toLowerCase().includes(t))
        && (!from || x.timestamp >= from) && (!to || x.timestamp <= to));
      // Not asked for a severity: the most severe first, then shown in time order.
      const picked = (min ? all.slice(0, limit) : [...all].sort((a, b) => severityRank(b.severity) - severityRank(a.severity)).slice(0, limit))
        .sort((a, b) => a.timestamp.getTime() - b.timestamp.getTime());
      const lines = picked.map((x) => {
        const id = book.add("T", { kind: "timeline", id: x.id, label: x.title, detail: `${day(x.timestamp)} UTC${x.host ? ` · ${x.host}` : ""}`, href: null });
        return `[${id}] ${day(x.timestamp)} | ${x.severity} | ${x.title} | ${x.category}${x.host ? ` | ${x.host}` : ""}`;
      });
      return { label: "Timeline", lines, rows: lines.length, total: all.length };
    }
    case "iocs": {
      const data = await ctx.caseData();
      const t = (f.text ?? f.ip ?? "").toLowerCase();
      const all = data.iocs.filter((x) => (!f.kind || !data.iocs.some((i) => i.type === f.kind) || x.type === f.kind) && (!t || x.value.toLowerCase().includes(t)));
      const lines = all.slice(0, limit).map((x) => {
        const id = book.add("I", { kind: "ioc", id: `${x.type}:${x.value}`, label: x.value, detail: `${x.type} · ${x.sources.join(", ")}`, href: null });
        return `[${id}] ${x.type} ${x.value} | seen in ${x.sources.join(", ")}`;
      });
      return { label: "Indicators", lines, rows: lines.length, total: all.length };
    }
    case "notes": {
      const notes = await prisma.caseNote.findMany({
        where: { caseId: ctx.caseId, ...(f.text ? { content: ci(f.text) } : {}) },
        orderBy: { createdAt: "desc" }, take: limit, include: { author: { select: { name: true, email: true } } },
      });
      const lines = notes.reverse().map((n) => {
        const id = book.add("N", { kind: "note", id: n.id, label: clip(n.content, 60), detail: `${day(n.createdAt)} · ${n.author?.name || n.author?.email || ""}`, href: `/cases/${ctx.caseId}` });
        return `[${id}] ${day(n.createdAt)} ${n.author?.name || n.author?.email || ""}: ${clip(n.content, 500)}`;
      });
      return { label: "Case notes", lines, rows: lines.length, total: null };
    }
    case "logs": return logs(await uploads(ctx.caseId), f, limit, book);
    case "ram": return ram(await uploads(ctx.caseId), f, limit, book);
    case "pcap": return pcap(await uploads(ctx.caseId), f, limit, book);
    case "host": return host(await uploads(ctx.caseId), f, limit, book);
  }
}

/** Collector findings whose evidence rows mention the text (titles alone miss file names, URLs…). */
async function findingsMentioning(caseId: string, text: string): Promise<Set<string>> {
  // As it appears inside JSON (a backslash is doubled), with LIKE's own wildcards escaped.
  const like = `%${JSON.stringify(text).slice(1, -1).replace(/[\\%_]/g, "\\$&")}%`;
  const rows = await prisma.$queryRaw<{ id: string }[]>`
    SELECT f.id::text AS id FROM findings f JOIN investigations i ON i.id = f.investigation_id
    WHERE i.case_id = ${caseId}::uuid AND (f.data->'evidence')::text ILIKE ${like} LIMIT 500`;
  return new Set(rows.map((r) => r.id));
}

/** " | user … | risk … | ATT&CK … | evidence (2 of 14): {…}; {…}" for collector findings. */
async function findingDigests(ids: string[], perFinding: number): Promise<Map<string, string>> {
  const out = new Map<string, string>();
  if (!ids.length) return out;
  const rows = await prisma.finding.findMany({ where: { id: { in: ids } }, select: { id: true, data: true } });
  const brief = (v: unknown): string => {
    if (v === null || v === undefined || v === "") return "";
    if (typeof v !== "object") return clip(String(v), 160);
    return Object.entries(v as Record<string, unknown>)
      .filter(([, x]) => x !== null && x !== undefined && x !== "" && typeof x !== "object")
      .slice(0, 8).map(([k, x]) => `${k}=${clip(String(x), 120)}`).join(", ");
  };
  for (const r of rows) {
    const d = (r.data ?? {}) as Record<string, unknown>;
    const host = d.host as { username?: string } | undefined;
    const risk = d.risk as { reason?: string; level?: string } | undefined;
    const mitre = Array.isArray(d.mitre) ? (d.mitre as Array<{ technique_id?: string; technique?: string }>).map((m) => [m.technique_id, m.technique].filter(Boolean).join(" ")).filter(Boolean) : [];
    const ev = Array.isArray(d.evidence) ? (d.evidence as unknown[]) : [];
    const parts = [
      host?.username && `user ${host.username}`,
      risk?.reason && `risk ${risk.level ? `${risk.level}: ` : ""}${clip(risk.reason, 200)}`,
      mitre.length && `ATT&CK ${mitre.slice(0, 3).join("; ")}`,
      ev.length && `evidence (${Math.min(perFinding, ev.length)} of ${ev.length}): ${ev.slice(0, perFinding).map((e) => `{${brief(e)}}`).join("; ")}`,
    ].filter(Boolean);
    if (parts.length) out.set(r.id, ` | ${parts.join(" | ")}`);
  }
  return out;
}

async function logs(up: Uploads, f: Filters, limit: number, book: RefBook): Promise<StepResult> {
  const list = byHost(up.log, f.host);
  if (!list.length) return { label: "Log events", lines: [], rows: 0, total: 0, note: f.host ? `No log uploads for host "${f.host}".` : "No log uploads." };
  const name = new Map(list.map((u) => [u.id, u]));
  const ts = range(f);
  const where = {
    uploadId: { in: list.map((u) => u.id) },
    ...(ts ? { timestamp: ts } : {}),
    ...(f.user ? { username: ci(f.user) } : {}),
    AND: [
      ...(f.process ? [{ OR: [{ process: ci(f.process) }, { commandLine: ci(f.process) }] }] : []),
      ...(f.kind ? [{ OR: [{ sourceApp: ci(f.kind) }, { eventType: ci(f.kind) }] }] : []),
      ...(f.ip ? [{ OR: [{ srcIp: f.ip }, { dstIp: f.ip }] }] : []),
      ...(f.text ? [{ OR: [{ message: ci(f.text) }, { commandLine: ci(f.text) }, { url: ci(f.text) }, { filePath: ci(f.text) }, { eventType: ci(f.text) }] }] : []),
    ],
  };
  const [rows, total] = await Promise.all([
    prisma.logEvent.findMany({ where, orderBy: [{ timestamp: "asc" }, { lineNumber: "asc" }], take: limit }),
    prisma.logEvent.count({ where }),
  ]);
  const lines = rows.map((e) => {
    const u = name.get(e.uploadId);
    const id = book.add("L", { kind: "log_event", id: e.id, label: `${e.sourceApp}${e.eventType ? ` ${e.eventType}` : ""} line ${e.lineNumber}`, detail: `${day(e.timestamp)} UTC · ${u?.filename ?? ""}`, href: `/log-analysis/${e.uploadId}` });
    const parts = [day(e.timestamp), e.sourceApp, e.eventType, u?.hostname && `host ${u.hostname}`, e.username && `user ${e.domain ? `${e.domain}\\` : ""}${e.username}`,
      e.srcIp && `src ${e.srcIp}${e.srcPort ? `:${e.srcPort}` : ""}`, e.dstIp && `dst ${e.dstIp}${e.dstPort ? `:${e.dstPort}` : ""}`, e.process && `proc ${e.process}`,
      e.commandLine && `cmd ${clip(e.commandLine, 300)}`, e.filePath && `file ${clip(e.filePath, 160)}`, e.url && `url ${clip(e.url, 160)}`, e.hashSha256 && `sha256 ${e.hashSha256}`,
      e.message && clip(e.message, 260)].filter(Boolean);
    return `[${id}] ${parts.join(" | ")}`;
  });
  return { label: "Log events", lines, rows: lines.length, total };
}

async function ram(up: Uploads, f: Filters, limit: number, book: RefBook): Promise<StepResult> {
  const list = byHost(up.ram, f.host);
  if (!list.length) return { label: "RAM", lines: [], rows: 0, total: 0, note: "No memory images." };
  const ids = list.map((u) => u.id);
  const hostOf = new Map(list.map((u) => [u.id, u.hostname ?? u.filename]));
  const kinds = f.kind === "processes" || f.kind === "connections" ? [f.kind] : ["processes", "connections"];
  const per = kinds.length === 2 ? Math.ceil(limit / 2) : limit;
  const lines: string[] = [];
  let total = 0;
  if (kinds.includes("processes")) {
    const t = f.process ?? f.text;
    const where = { uploadId: { in: ids }, ...(t ? { OR: [{ name: ci(t) }, { path: ci(t) }, { commandLine: ci(t) }] } : {}) };
    const [rows, n] = await Promise.all([prisma.ramProcess.findMany({ where, orderBy: [{ createTime: "asc" }], take: per }), prisma.ramProcess.count({ where })]);
    total += n;
    for (const p of rows) {
      const id = book.add("P", { kind: "ram_process", id: p.id, label: `${p.name} (PID ${p.pid})`, detail: hostOf.get(p.uploadId) ?? null, href: `/ram-analysis/${p.uploadId}` });
      lines.push(`[${id}] process ${p.name} pid ${p.pid}${p.ppid != null ? ` ppid ${p.ppid}` : ""} | ${hostOf.get(p.uploadId)}${p.createTime ? ` | started ${day(p.createTime)}` : ""}${p.exitTime ? ` | exited ${day(p.exitTime)}` : ""}${p.path ? ` | ${clip(p.path, 160)}` : ""}${p.commandLine ? ` | cmd ${clip(p.commandLine, 300)}` : ""}`);
    }
  }
  if (kinds.includes("connections")) {
    const t = f.process ?? (f.ip ? undefined : f.text);
    const where = {
      uploadId: { in: ids },
      ...(f.ip ? { OR: [{ foreignAddr: f.ip }, { localAddr: f.ip }] } : {}),
      ...(t ? { processName: ci(t) } : {}),
    };
    const [rows, n] = await Promise.all([prisma.ramNetworkConnection.findMany({ where, take: per }), prisma.ramNetworkConnection.count({ where })]);
    total += n;
    for (const c of rows) {
      const id = book.add("C", { kind: "ram_connection", id: c.id, label: `${c.processName ?? "?"} → ${c.foreignAddr ?? "?"}:${c.foreignPort ?? ""}`, detail: hostOf.get(c.uploadId) ?? null, href: `/ram-analysis/${c.uploadId}` });
      lines.push(`[${id}] connection ${c.protocol ?? ""} ${c.localAddr ?? "?"}:${c.localPort ?? ""} -> ${c.foreignAddr ?? "?"}:${c.foreignPort ?? ""} ${c.state ?? ""} | pid ${c.pid ?? "?"} ${c.processName ?? ""} | ${hostOf.get(c.uploadId)}${c.created ? ` | ${day(c.created)}` : ""}`);
    }
  }
  return { label: `RAM ${kinds.join(" and ")}`, lines, rows: lines.length, total };
}

async function pcap(up: Uploads, f: Filters, limit: number, book: RefBook): Promise<StepResult> {
  const list = byHost(up.pcap, f.host);
  if (!list.length) return { label: "PCAP", lines: [], rows: 0, total: 0, note: "No captures." };
  const ids = list.map((u) => u.id);
  const name = new Map(list.map((u) => [u.id, u.hostname ?? u.filename]));
  const kinds = f.kind === "conversations" || f.kind === "dns" ? [f.kind] : ["conversations", "dns"];
  const per = kinds.length === 2 ? Math.ceil(limit / 2) : limit;
  const lines: string[] = [];
  let total = 0;
  if (kinds.includes("conversations")) {
    const ts = range(f);
    const where = {
      uploadId: { in: ids }, ...(ts ? { firstSeen: ts } : {}),
      AND: [
        ...(f.ip ? [{ OR: [{ addrA: f.ip }, { addrB: f.ip }] }] : []),
        ...(f.text ? [{ tlsSni: ci(f.text) }] : []),
      ],
    };
    // Largest flows first: where data moved.
    const [rows, n] = await Promise.all([prisma.pcapConversation.findMany({ where, orderBy: [{ bytesAtoB: "desc" }], take: per }), prisma.pcapConversation.count({ where })]);
    total += n;
    for (const c of rows) {
      const id = book.add("Q", { kind: "pcap_conversation", id: c.id, label: `${c.addrA}:${c.portA ?? ""} ↔ ${c.addrB}:${c.portB ?? ""}`, detail: name.get(c.uploadId) ?? null, href: `/pcap-analysis/${c.uploadId}` });
      lines.push(`[${id}] ${c.protocol} ${c.addrA}:${c.portA ?? ""} <-> ${c.addrB}:${c.portB ?? ""} | A->B ${c.packetsAtoB} pkts ${c.bytesAtoB} B, B->A ${c.packetsBtoA} pkts ${c.bytesBtoA} B | ${day(c.firstSeen)} to ${day(c.lastSeen)}${c.tlsSni ? ` | SNI ${c.tlsSni}` : ""} | ${name.get(c.uploadId)}`);
    }
  }
  if (kinds.includes("dns")) {
    const where = {
      uploadId: { in: ids },
      ...(f.text ? { queryName: ci(f.text) } : {}),
      ...(f.ip ? { responseIps: { has: f.ip } } : {}),
    };
    const [rows, n] = await Promise.all([prisma.pcapDnsQuery.findMany({ where, orderBy: [{ count: "desc" }], take: per }), prisma.pcapDnsQuery.count({ where })]);
    total += n;
    for (const d of rows) {
      const id = book.add("D", { kind: "pcap_dns", id: d.id, label: d.queryName, detail: name.get(d.uploadId) ?? null, href: `/pcap-analysis/${d.uploadId}` });
      lines.push(`[${id}] DNS ${d.queryType ?? ""} ${d.queryName} x${d.count}${d.responseIps.length ? ` -> ${d.responseIps.slice(0, 5).join(", ")}` : ""} | ${day(d.firstSeen)} to ${day(d.lastSeen)} | ${name.get(d.uploadId)}`);
    }
  }
  return { label: `PCAP ${kinds.join(" and ")}`, lines, rows: lines.length, total };
}

async function host(up: Uploads, f: Filters, limit: number, book: RefBook): Promise<StepResult> {
  const list = byHost(up.host, f.host);
  if (!list.length) return { label: "Host artifacts", lines: [], rows: 0, total: 0, note: "No Host Artifacts collections." };
  const hostOf = new Map(list.map((u) => [u.id, u.hostname ?? "collection"]));
  const all = SOURCE_INFO.host.kinds!;
  const kinds = f.kind && all.includes(f.kind) ? [f.kind] : all;
  const per = Math.max(12, Math.ceil(limit / kinds.length));
  const file = { file: { uploadId: { in: list.map((u) => u.id) } } };
  const withUpload = { file: { select: { uploadId: true } } };
  const t = f.text ?? f.process;
  const lines: string[] = [];
  let total = 0;
  const add = (prefix: string, kind: string, id: string, uploadId: string, label: string, line: string) => {
    const ref = book.add(prefix, { kind, id, label, detail: `${kind.replace("host_", "")} · ${hostOf.get(uploadId)}`, href: `/host-artifacts/${uploadId}` });
    lines.push(`[${ref}] ${line} | ${hostOf.get(uploadId)}`);
  };
  if (kinds.includes("autoruns")) {
    const where = { ...file, ...(t ? { OR: [{ valueData: ci(t) }, { keyPath: ci(t) }, { valueName: ci(t) }] } : {}) };
    const [rows, n] = await Promise.all([prisma.autorunEntry.findMany({ where, include: withUpload, take: per }), prisma.autorunEntry.count({ where })]);
    total += n;
    for (const r of rows) add("H", "host_autorun", r.id, r.file.uploadId, r.valueName ?? r.keyPath, `autorun ${r.category} | ${clip(r.keyPath, 160)}${r.valueName ? ` \\ ${r.valueName}` : ""} = ${clip(r.valueData, 260)}`);
  }
  if (kinds.includes("prefetch")) {
    const ts = range(f);
    const where = { ...file, ...(t ? { executableName: ci(t) } : {}), ...(ts ? { firstRunTime: ts } : {}) };
    const [rows, n] = await Promise.all([prisma.prefetchEntry.findMany({ where, include: withUpload, orderBy: { firstRunTime: "asc" }, take: per }), prisma.prefetchEntry.count({ where })]);
    total += n;
    for (const r of rows) {
      const runs = [...r.lastRunTimes].sort((a, b) => b.getTime() - a.getTime());
      add("H", "host_prefetch", r.id, r.file.uploadId, r.executableName, `prefetch ${r.executableName} | runs ${r.runCount ?? "?"} | last ${day(runs[0])}${r.firstRunTime ? ` | earliest ${day(r.firstRunTime)}` : ""}`);
    }
  }
  if (kinds.includes("amcache")) {
    const ts = range(f);
    const where = { ...file, ...(t ? { OR: [{ path: ci(t) }, { publisher: ci(t) }, { sha1: ci(t) }] } : {}), ...(ts ? { firstSeen: ts } : {}) };
    const [rows, n] = await Promise.all([prisma.amcacheEntry.findMany({ where, include: withUpload, orderBy: { firstSeen: "desc" }, take: per }), prisma.amcacheEntry.count({ where })]);
    total += n;
    for (const r of rows) add("H", "host_amcache", r.id, r.file.uploadId, r.path.split(/[\\/]/).pop() ?? r.path, `amcache ${clip(r.path, 200)}${r.sha1 ? ` | sha1 ${r.sha1}` : ""}${r.publisher ? ` | ${r.publisher}` : ""}${r.firstSeen ? ` | first ${day(r.firstSeen)}` : ""}`);
  }
  if (kinds.includes("shimcache")) {
    const where = { ...file, ...(t ? { path: ci(t) } : {}) };
    const [rows, n] = await Promise.all([prisma.shimcacheEntry.findMany({ where, include: withUpload, orderBy: { order: "asc" }, take: per }), prisma.shimcacheEntry.count({ where })]);
    total += n;
    for (const r of rows) add("H", "host_shimcache", r.id, r.file.uploadId, r.path.split(/[\\/]/).pop() ?? r.path, `shimcache #${r.order} ${clip(r.path, 200)}${r.lastModified ? ` | modified ${day(r.lastModified)}` : ""}${r.executionFlag != null ? ` | executed ${r.executionFlag}` : ""}`);
  }
  if (kinds.includes("bam")) {
    const ts = range(f);
    const where = { ...file, ...(t ? { path: ci(t) } : {}), ...(ts ? { lastExecuted: ts } : {}) };
    const [rows, n] = await Promise.all([prisma.bamEntry.findMany({ where, include: withUpload, orderBy: { lastExecuted: "desc" }, take: per }), prisma.bamEntry.count({ where })]);
    total += n;
    for (const r of rows) add("H", "host_bam", r.id, r.file.uploadId, r.path.split(/[\\/]/).pop() ?? r.path, `BAM ${clip(r.path, 200)} | sid ${r.sid}${r.lastExecuted ? ` | last run ${day(r.lastExecuted)}` : ""}`);
  }
  return { label: `Host artifacts (${kinds.join(", ")})`, lines, rows: lines.length, total };
}
