/**
 * Evidence Store: storage sources, quotas, blobs, custody — the server-side core shared by
 * the /api/cases/[id]/evidence/**, /api/evidence/** and /api/settings/evidence-storage/**
 * routes. See docs/design/evidence-store-and-disk-images.md.
 *
 * Stored bytes live on admin-managed storage sources (any directory on the server: the
 * default one or an attached drive), content-addressed per organization:
 *   <source>/blobs/<scope>/ab/cd/<sha256>   read-only (0440)
 *   <source>/staging/<uploadId>.partial     uploads in progress
 * Staging and blobs share a source, so finishing an upload is a rename, never a copy.
 */
import fs from "fs";
import path from "path";
import { prisma } from "@/lib/db/prisma";
import type { Prisma, EvidenceStorageSource } from "@prisma/client";

const GB = BigInt(1024 ** 3);

/** Outside the app directory on purpose: the updater snapshots the app directory before
 *  every update and wipes/restores it on rollback (deploy/forensicator-update.sh). */
export const DEFAULT_SOURCE_PATH = process.env.EVIDENCE_STORE_DIR || "/var/lib/forensicator/evidence-store";

/** Per-organization default when no EvidenceQuota row exists. */
export function defaultQuotaBytes(): bigint {
  const gb = Number(process.env.EVIDENCE_DEFAULT_QUOTA_GB);
  return BigInt(Number.isFinite(gb) && gb > 0 ? Math.floor(gb) : 500) * GB;
}

/** Resumable uploads of multi-hundred-GB images can take days over a slow link. */
export const UPLOAD_TTL_MS = 7 * 24 * 60 * 60 * 1000;

/** "none" stands for cases without an organization. */
export function scopeOf(organizationId: string | null | undefined): string {
  return organizationId ?? "none";
}

// ── Storage sources ──────────────────────────────────────────────────────────

export type SourceSpace = { totalBytes: bigint; freeBytes: bigint; reserveBytes: bigint; writable: boolean; error: string | null };

/** max(10 GB, 5 % of the volume) unless the source sets its own reserve. */
export function effectiveReserve(source: Pick<EvidenceStorageSource, "reserveBytes">, totalBytes: bigint): bigint {
  if (source.reserveBytes !== null && source.reserveBytes !== undefined) return source.reserveBytes;
  const pct = totalBytes / BigInt(20);
  const min = BigInt(10) * GB;
  return pct > min ? pct : min;
}

export async function sourceSpace(source: EvidenceStorageSource): Promise<SourceSpace> {
  try {
    const st = await fs.promises.statfs(source.path);
    const totalBytes = BigInt(st.blocks) * BigInt(st.bsize);
    const freeBytes = BigInt(st.bavail) * BigInt(st.bsize);
    let writable = true;
    try { await fs.promises.access(source.path, fs.constants.W_OK); } catch { writable = false; }
    return { totalBytes, freeBytes, reserveBytes: effectiveReserve(source, totalBytes), writable, error: writable ? null : "Not writable by the Forensicator service user" };
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    return { totalBytes: BigInt(0), freeBytes: BigInt(0), reserveBytes: BigInt(0), writable: false, error: code === "ENOENT" ? "Directory does not exist" : `Cannot read the directory (${code ?? String(e)})` };
  }
}

/** The default source row, created on first use. Its directory is made by the installer
 *  (deploy/provision.sh, deploy/forensicator-update.sh); if it is missing, the settings page
 *  says so instead of the app trying to create directories outside its own tree. */
export async function ensureDefaultSource(): Promise<void> {
  const count = await prisma.evidenceStorageSource.count();
  if (count > 0) return;
  await prisma.evidenceStorageSource.upsert({
    where: { path: DEFAULT_SOURCE_PATH },
    create: { name: "Default", path: DEFAULT_SOURCE_PATH, isDefault: true },
    update: {},
  });
}

/** Directories Core must never store evidence in: its own tree and system locations. */
export function validateSourcePath(raw: string): { ok: true; path: string } | { ok: false; error: string } {
  const p = typeof raw === "string" ? raw.trim() : "";
  if (!p || !path.isAbsolute(p)) return { ok: false, error: "Enter an absolute directory path on the Core server, e.g. /mnt/evidence1." };
  const stripped = p.length > 1 ? p.replace(/\/+$/, "") : p;
  const resolved = path.resolve(stripped);
  if (resolved !== stripped) return { ok: false, error: "Use a normalized path (no '..', '.' or repeated slashes)." };
  const appDir = path.resolve(process.cwd());
  const inside = (parent: string) => resolved === parent || resolved.startsWith(parent + path.sep);
  if (inside(appDir) || appDir.startsWith(resolved + path.sep)) {
    return { ok: false, error: `Evidence can't be stored inside or above the application directory (${appDir}): updates snapshot and replace it.` };
  }
  for (const sys of ["/", "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/root", "/run", "/sbin", "/sys", "/usr", "/var/log", "/tmp"]) {
    if (resolved === sys || (sys !== "/" && inside(sys))) return { ok: false, error: `${sys} is a system location; use a dedicated directory or mount point.` };
  }
  return { ok: true, path: resolved };
}

async function stagingBytesOnSource(sourceId: string): Promise<bigint> {
  const agg = await prisma.evidenceUpload.aggregate({
    where: { sourceId, status: "uploading" },
    _sum: { totalBytes: true, receivedBytes: true },
  });
  // Space still to be written by uploads in progress (what they have written is already
  // out of the free figure statfs reports).
  return (agg._sum.totalBytes ?? BigInt(0)) - (agg._sum.receivedBytes ?? BigInt(0));
}

/** The enabled source allowed for `scope` with the most room after its reserve and the
 *  uploads already heading to it; null when none can take `bytes`. */
export async function chooseSource(scope: string, bytes: bigint): Promise<{ source: EvidenceStorageSource; room: bigint } | { source: null; reason: string }> {
  await ensureDefaultSource();
  const sources = await prisma.evidenceStorageSource.findMany({ where: { acceptsNew: true } });
  const allowed = sources.filter((s) => s.organizationIds.length === 0 || (scope !== "none" && s.organizationIds.includes(scope)));
  if (allowed.length === 0) return { source: null, reason: "No storage source accepts new evidence for this organization. An administrator can add one in Settings > Evidence Storage." };
  let best: { source: EvidenceStorageSource; room: bigint } | null = null;
  const problems: string[] = [];
  for (const s of allowed) {
    const space = await sourceSpace(s);
    if (!space.writable) { problems.push(`${s.name}: ${space.error}`); continue; }
    const room = space.freeBytes - space.reserveBytes - (await stagingBytesOnSource(s.id));
    if (!best || room > best.room) best = { source: s, room };
  }
  if (!best) return { source: null, reason: `No storage source is usable (${problems.join("; ")}).` };
  if (best.room < bytes) {
    return { source: null, reason: `Not enough storage space: the largest source (${best.source.name}) has ${formatBytes(best.room > BigInt(0) ? best.room : BigInt(0))} free after its reserve and uploads in progress; this needs ${formatBytes(bytes)}. An administrator can add a storage source in Settings > Evidence Storage.` };
  }
  return best;
}

export function blobRelPath(scope: string, sha256: string): string {
  return path.join("blobs", scope, sha256.slice(0, 2), sha256.slice(2, 4), sha256);
}

export function absolutePath(source: Pick<EvidenceStorageSource, "path">, relPath: string): string {
  const abs = path.resolve(source.path, relPath);
  if (!abs.startsWith(path.resolve(source.path) + path.sep)) throw new Error("Path escapes its storage source");
  return abs;
}

// ── Quotas ───────────────────────────────────────────────────────────────────

/** null = unlimited. */
export async function quotaFor(scope: string): Promise<bigint | null> {
  const row = await prisma.evidenceQuota.findUnique({ where: { scope } });
  return row ? row.quotaBytes : defaultQuotaBytes();
}

/** Stored bytes (each blob once) plus the full size of uploads, copies from evidence
 *  locations and collections from disk images still in progress. */
export async function usageFor(scope: string): Promise<{ storedBytes: bigint; uploadingBytes: bigint; usedBytes: bigint }> {
  const organizationId = scope === "none" ? null : scope;
  const [stored, uploading, jobs] = await Promise.all([
    prisma.evidenceBlob.aggregate({ where: { scope }, _sum: { sizeBytes: true } }),
    prisma.evidenceUpload.aggregate({ where: { status: "uploading", organizationId }, _sum: { totalBytes: true } }),
    prisma.evidenceJob.aggregate({ where: { status: { in: ["queued", "running"] }, kind: { in: ["copy_from_location", "collect", "analyse_image", "store_files"] }, organizationId }, _sum: { totalBytes: true } }),
  ]);
  const storedBytes = stored._sum.sizeBytes ?? BigInt(0);
  const uploadingBytes = (uploading._sum.totalBytes ?? BigInt(0)) + (jobs._sum.totalBytes ?? BigInt(0));
  return { storedBytes, uploadingBytes, usedBytes: storedBytes + uploadingBytes };
}

/** null when `bytes` more fits the organization's quota; else the message to show. */
export async function quotaProblem(scope: string, bytes: bigint): Promise<string | null> {
  const quota = await quotaFor(scope);
  if (quota === null) return null;
  const { usedBytes } = await usageFor(scope);
  if (usedBytes + bytes <= quota) return null;
  const left = quota - usedBytes;
  return `This would exceed the organization's evidence quota: ${formatBytes(usedBytes)} of ${formatBytes(quota)} used (including uploads in progress), ${formatBytes(left > BigInt(0) ? left : BigInt(0))} left, this needs ${formatBytes(bytes)}. An administrator can raise the quota in Settings > Evidence Storage.`;
}

// ── Custody ──────────────────────────────────────────────────────────────────

export type CustodyActor = { id: string | null; email: string | null; ip: string | null };

export async function logCustody(
  db: Prisma.TransactionClient | typeof prisma,
  e: { itemId: string; caseId: string; action: string; actor: CustodyActor; details?: Record<string, unknown> },
): Promise<void> {
  await db.evidenceCustodyEvent.create({
    data: {
      itemId: e.itemId, caseId: e.caseId, action: e.action,
      actorId: e.actor.id, actorEmail: e.actor.email, actorIp: e.actor.ip,
      details: (e.details ?? undefined) as Prisma.InputJsonValue | undefined,
    },
  });
}

export function requestIp(headers: Headers): string | null {
  return headers.get("x-forwarded-for")?.split(",")[0]?.trim() || headers.get("x-real-ip") || null;
}

// ── Uploads ──────────────────────────────────────────────────────────────────

/** Marks expired uploads and removes their partial files. Called lazily by the upload
 *  routes and hourly by winartifacts-staged-cleanup-worker.ts. */
export async function sweepExpiredEvidenceUploads(): Promise<number> {
  const expired = await prisma.evidenceUpload.findMany({
    where: { status: "uploading", expiresAt: { lt: new Date() } },
    include: { source: true },
  });
  for (const u of expired) {
    try { await fs.promises.unlink(absolutePath(u.source, u.stagingRelPath)); } catch { /* already gone */ }
  }
  if (expired.length) {
    await prisma.evidenceUpload.updateMany({ where: { id: { in: expired.map((u) => u.id) } }, data: { status: "expired" } });
  }
  return expired.length;
}

// ── Kinds ────────────────────────────────────────────────────────────────────

const KIND_BY_EXT: [RegExp, string][] = [
  [/\.(e01|ex01|l01|s01|e\d{2}|dd|img|raw|vmdk|vhd|vhdx|vdi|qcow2?|00[01]|dmg|iso|aff4?)$/i, "disk_image"],
  [/\.(mem|vmem|lime|dmp|hiberfil|vmss|vmsn|bin\.mem)$/i, "memory_image"],
  [/\.(pcapng|pcap|cap|etl)$/i, "pcap"],
  [/\.evtx$/i, "evtx"],
  [/\.(zip|7z|rar|tar|tgz|gz|bz2|xz|zst|cab)$/i, "archive"],
  [/\.(pdf|docx?|xlsx?|pptx?|odt|ods|txt|csv|json|md|html?|eml|msg)$/i, "document"],
];

/** From the file's first bytes when they are conclusive, else its name. */
export function detectKind(name: string, head: Buffer | null): string {
  if (head && head.length >= 8) {
    const ascii = head.subarray(0, 8).toString("latin1");
    if (ascii.startsWith("EVF\x09\x0d\x0a\xff\x00") || ascii.startsWith("EVF2") || ascii.startsWith("LVF")) return "disk_image";
    if (ascii.startsWith("KDMV") || ascii.startsWith("vhdxfile") || ascii.startsWith("QFI\xfb") || ascii.startsWith("conectix")) return "disk_image";
    if (ascii.startsWith("ElfFile")) return "evtx";
    const magic = head.readUInt32LE(0);
    if (magic === 0xa1b2c3d4 || magic === 0xd4c3b2a1 || magic === 0xa1b23c4d || magic === 0x4d3cb2a1 || magic === 0x0a0d0d0a) return "pcap";
  }
  for (const [re, kind] of KIND_BY_EXT) if (re.test(name)) return kind;
  return "file";
}

// ── Helpers ──────────────────────────────────────────────────────────────────

export function formatBytes(n: bigint | number): string {
  let v = Number(n);
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return `${v >= 100 || i === 0 ? v.toFixed(0) : v.toFixed(1)} ${units[i]}`;
}

/** Accepts an MD5, SHA-1 or SHA-256 in hex; returns it lowercased, or null. */
export function normalizeExpectedHash(raw: unknown): string | null | "invalid" {
  if (raw === undefined || raw === null || raw === "") return null;
  if (typeof raw !== "string") return "invalid";
  const h = raw.trim().toLowerCase();
  return /^([0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$/.test(h) ? h : "invalid";
}

/** File and folder names: no path separators, no control characters, not "." or "..". */
export function cleanName(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const n = raw.trim();
  if (!n || n === "." || n === ".." || n.length > 255 || /[\/\\\x00-\x1f]/.test(n)) return null;
  return n;
}
