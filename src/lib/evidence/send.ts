/**
 * Evidence Store → analyses. Each analysis gets its own copy of the file in its own storage
 * directory, exactly as if it had been uploaded there, so the analyses and their cleanup stay
 * unchanged: a hardlink when the directories share a file system (no extra space, and the
 * blob is read-only, so no analysis can alter the evidence), a copy otherwise. Deleting the
 * analysis removes only its own link or copy.
 *
 * Same limits and rules as the analyses' own upload routes; every send is in the item's
 * custody log with the analysis upload it created.
 */
import fs from "fs";
import path from "path";
import zlib from "zlib";
import { prisma } from "@/lib/db/prisma";
import type { EvidenceItem, EvidenceBlob, EvidenceStorageSource, EvidenceLocation } from "@prisma/client";
import { getPcapDir, getRamDir, getWinArtifactsDir, getWinArtifactsMaxUploadBytes } from "@/lib/settings/system";
import { getPcapQueue, getRamQueue, getWinArtifactsQueue } from "@/lib/jobs/queues";
import { ALLOWED_OS_TYPES, getMaxBytes as getRamMaxBytes, matchedExtension } from "@/lib/ram-analysis/upload-shared";
import { createLogUpload } from "@/lib/log-analysis/create-upload";
import { ingestInvestigationZip, MAX_INVESTIGATION_ZIP_BYTES } from "@/lib/upload/ingest-investigation";
import { UploadValidationError } from "@/lib/upload/zip";
import type { AuthActor } from "@/lib/auth/api-guard";
import { classifyForUpload } from "@/lib/windows-artifacts/collector-layout";
import { parseCollectionManifest, verifyAgainstManifest, type ParsedCollectionManifest } from "@/lib/windows-artifacts/collection-manifest";
import type { WinArtifactFileRole } from "@/lib/windows-artifacts/types";
import { formatBytes, logCustody, type CustodyActor } from "./store";
import { itemFilePath, notHashedYet } from "./item-file";

export type StoredItem = EvidenceItem & { blob: (EvidenceBlob & { source: EvidenceStorageSource }) | null; location?: EvidenceLocation | null };
export type SendCase = { id: string; organizationId: string | null };
export type SendResult = { ok: true; target: string; uploadId: string; href: string; detail?: string; summary?: unknown } | { ok: false; status: number; error: string };

const fail = (status: number, error: string): SendResult => ({ ok: false, status, error });

/** Stored blob, or the file on an evidence location for linked items. */
function blobPath(item: StoredItem): Promise<string> {
  return itemFilePath(item);
}

/** Puts the item's bytes at `dest`: hardlink, or a copy across file systems (space-checked).
 *  A linked item becomes a symlink to the file on its (read-only) evidence location, so a
 *  multi-GB image is never copied; deleting the analysis removes only the symlink. */
export async function materialize(item: StoredItem, dest: string): Promise<void> {
  const src = await blobPath(item);
  await fs.promises.mkdir(path.dirname(dest), { recursive: true });
  if (item.storage === "linked") {
    await fs.promises.symlink(src, dest);
    return;
  }
  try {
    await fs.promises.link(src, dest);
    return;
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    if (code !== "EXDEV" && code !== "EPERM" && code !== "EMLINK" && code !== "ENOTSUP") throw e;
  }
  const st = await fs.promises.statfs(path.dirname(dest)).catch(() => null);
  if (st && BigInt(st.bavail) * BigInt(st.bsize) < item.sizeBytes + BigInt(1024 ** 3)) {
    throw new Error(`Not enough free space to copy ${formatBytes(item.sizeBytes)} into ${path.dirname(dest)} (it is on a different drive from the Evidence Store, so the file can't be linked).`);
  }
  await fs.promises.copyFile(src, dest, fs.constants.COPYFILE_EXCL);
}

function provenanceNote(item: StoredItem, extra?: string | null): string {
  return [extra, `From the Evidence Store: ${item.name} (SHA-256 ${item.sha256})`].filter(Boolean).join("\n");
}

async function recordSent(item: StoredItem, actor: CustodyActor, target: string, uploadId: string, extra: Record<string, unknown> = {}) {
  await logCustody(prisma, { itemId: item.id, caseId: item.caseId, action: "sent_to_analysis", actor, details: { target, uploadId, ...extra } });
}

type Meta = { hostname?: string | null; assetName?: string | null; ipAddress?: string | null; notes?: string | null };

// ── Log Analysis ─────────────────────────────────────────────────────────────

export async function sendToLog(item: StoredItem, kase: SendCase, actor: CustodyActor & { id: string }, opts: Meta & { sourceType?: string | null }): Promise<SendResult> {
  const pending = notHashedYet(item);
  if (pending) return fail(409, pending);
  const evtx = item.kind === "evtx" || item.name.toLowerCase().endsWith(".evtx");
  if (!evtx && !opts.sourceType) return fail(400, "Choose the log format (decoder) for this file.");
  const result = await createLogUpload({
    filename: item.name, size: Number(item.sizeBytes), read: async () => fs.promises.readFile(await blobPath(item)),
    sourceType: opts.sourceType || "windows-event",
    hostname: opts.hostname, assetName: opts.assetName, ipAddress: opts.ipAddress,
    notes: provenanceNote(item, opts.notes), uploadedById: actor.id, kase,
  });
  if (!result.ok) return fail(result.status, result.message);
  await recordSent(item, actor, "log_analysis", result.upload.id);
  return { ok: true, target: "log_analysis", uploadId: result.upload.id, href: `/log-analysis/${result.upload.id}` };
}

// ── Investigations (the collector's findings ZIP) ────────────────────────────

export async function sendToInvestigation(
  item: StoredItem, kase: SendCase, actor: CustodyActor & { id: string }, authActor: AuthActor,
  opts: { title?: string | null; description?: string | null; tags?: string[] },
): Promise<SendResult> {
  const pending = notHashedYet(item);
  if (pending) return fail(409, pending);
  if (!/\.zip$/i.test(item.name)) return fail(400, "Only the collector's investigation .zip can be sent to Investigations.");
  if (item.sizeBytes > BigInt(MAX_INVESTIGATION_ZIP_BYTES)) return fail(413, "Investigation ZIPs are limited to 100 MB.");
  try {
    const r = await ingestInvestigationZip({
      buffer: await fs.promises.readFile(await blobPath(item)),
      archiveName: item.name, archiveSize: Number(item.sizeBytes),
      caseId: kase.id, organizationId: kase.organizationId, actor: authActor,
      title: opts.title || undefined,
      description: [opts.description, `From the Evidence Store: ${item.name} (SHA-256 ${item.sha256})`].filter(Boolean).join("\n"),
      formMetadata: opts.tags?.length ? { tags: opts.tags } : undefined,
    });
    await recordSent(item, actor, "investigation", r.investigationId, { findings: (r.response.findings as { total: number }).total });
    return { ok: true, target: "investigation", uploadId: r.investigationId, href: `/investigations/${r.investigationId}`, detail: `${(r.response.findings as { total: number }).total} findings`, summary: r.response };
  } catch (e) {
    if (e instanceof UploadValidationError) {
      const issues = (e.issues ?? []).slice(0, 5).map((i) => `${i.path}: ${i.message}`).join("; ");
      return fail(400, `${e.message}${issues ? ` (${issues})` : ""}`);
    }
    if (e instanceof SyntaxError || (e as Error).name === "ZodError") return fail(400, `The archive's metadata is not valid: ${(e as Error).message}`);
    throw e;
  }
}

// ── PCAP Analysis ────────────────────────────────────────────────────────────

const PCAP_MAX_BYTES = 500 * 1024 * 1024; // same as POST /api/pcap-analysis/uploads

export async function sendToPcap(item: StoredItem, kase: SendCase, actor: CustodyActor & { id: string }, opts: Meta): Promise<SendResult> {
  const pending = notHashedYet(item);
  if (pending) return fail(409, pending);
  const ext = path.extname(item.name).toLowerCase();
  if (ext !== ".pcap" && ext !== ".pcapng") return fail(400, "Only .pcap and .pcapng files can go to PCAP Analysis (rename the item if it is a capture with another extension).");
  if (item.sizeBytes > BigInt(PCAP_MAX_BYTES)) return fail(413, "Maximum PCAP file size is 500 MB.");

  const upload = await prisma.pcapUpload.create({
    data: {
      filename: item.name, fileSize: Number(item.sizeBytes), sha256: item.sha256!, status: "queued",
      hostname: opts.hostname ?? null, assetName: opts.assetName ?? null, ipAddress: opts.ipAddress ?? null,
      notes: provenanceNote(item, opts.notes), uploadedById: actor.id, organizationId: kase.organizationId, caseId: kase.id,
    },
  });
  const storagePath = path.join(await getPcapDir(), `${upload.id}${ext}`);
  try {
    await materialize(item, storagePath);
  } catch (e) {
    await prisma.pcapUpload.delete({ where: { id: upload.id } }).catch(() => {});
    return fail(507, (e as Error).message);
  }
  const job = await getPcapQueue().add("process-pcap", { pcapUploadId: upload.id });
  await prisma.pcapUpload.update({ where: { id: upload.id }, data: { storagePath, jobId: job.id ?? null } });
  await recordSent(item, actor, "pcap_analysis", upload.id);
  return { ok: true, target: "pcap_analysis", uploadId: upload.id, href: `/pcap-analysis/${upload.id}` };
}

// ── RAM Analysis ─────────────────────────────────────────────────────────────

export async function sendToRam(item: StoredItem, kase: SendCase, actor: CustodyActor & { id: string }, opts: Meta & { osType?: string | null }): Promise<SendResult> {
  const pending = notHashedYet(item);
  if (pending) return fail(409, pending);
  const osType = opts.osType ?? "";
  if (!ALLOWED_OS_TYPES.includes(osType)) return fail(400, "Choose the memory image's operating system.");
  const ext = matchedExtension(item.name, osType);
  if (!ext) return fail(400, `This file's extension isn't one RAM Analysis accepts for ${osType}. Rename the item if it is a memory image with another extension.`);
  if (item.sizeBytes > BigInt(getRamMaxBytes())) return fail(413, `Maximum RAM image size is ${(getRamMaxBytes() / 1024 ** 3).toFixed(0)} GB.`);

  const upload = await prisma.ramUpload.create({
    data: {
      filename: item.name, fileSize: item.sizeBytes, sha256: item.sha256!, status: "queued", storagePath: "", osType,
      hostname: opts.hostname ?? null, assetName: opts.assetName ?? null, ipAddress: opts.ipAddress ?? null,
      notes: provenanceNote(item, opts.notes), uploadedById: actor.id, organizationId: kase.organizationId, caseId: kase.id,
    },
  });
  const storagePath = path.join(await getRamDir(), `${upload.id}${ext}`);
  try {
    await materialize(item, storagePath);
  } catch (e) {
    await prisma.ramUpload.delete({ where: { id: upload.id } }).catch(() => {});
    return fail(507, (e as Error).message);
  }
  const job = await getRamQueue().add("process-ram", { ramUploadId: upload.id });
  await prisma.ramUpload.update({ where: { id: upload.id }, data: { storagePath, jobId: job.id ?? null } });
  await recordSent(item, actor, "ram_analysis", upload.id);
  return { ok: true, target: "ram_analysis", uploadId: upload.id, href: `/ram-analysis/${upload.id}` };
}

// ── Host Artifacts (a collector folder) ──────────────────────────────────────

const LOG_PART_BYTES = 45 * 1024 * 1024; // same as the Host Artifacts upload page

/** Every item under `folderId`, with its path relative to that folder. */
export async function itemsUnder(caseId: string, folderId: string | null): Promise<{ item: StoredItem; relPath: string }[]> {
  const out: { item: StoredItem; relPath: string }[] = [];
  const walk = async (id: string | null, prefix: string, depth: number) => {
    if (depth > 32) return;
    const items = await prisma.evidenceItem.findMany({ where: { caseId, folderId: id }, include: { blob: { include: { source: true } }, location: true } });
    for (const item of items) out.push({ item, relPath: prefix + item.name });
    const subs = await prisma.evidenceFolder.findMany({ where: { caseId, parentId: id }, select: { id: true, name: true } });
    for (const f of subs) await walk(f.id, `${prefix}${f.name}/`, depth + 1);
  };
  await walk(folderId, "", 0);
  return out;
}

/** Collector paths start at WindowsArtifacts/LinuxArtifacts/MacArtifacts: drop whatever the
 *  store folder has above that (e.g. "HOST-01/artifacts/WindowsArtifacts/..."). */
function collectorRelPath(relPath: string, folderName: string | null): string {
  const parts = relPath.split("/");
  const i = parts.findIndex((p) => /^(windows|linux|mac)artifacts$/i.test(p));
  if (i >= 0) return parts.slice(i).join("/");
  if (folderName && /^(windows|linux|mac)artifacts$/i.test(folderName)) return `${folderName}/${relPath}`;
  return relPath;
}

function splitAtLines(buf: Buffer, max: number): Buffer[] {
  if (buf.length <= max) return [buf];
  const parts: Buffer[] = [];
  let start = 0;
  while (start < buf.length) {
    let end = Math.min(start + max, buf.length);
    if (end < buf.length) {
      const nl = buf.lastIndexOf(10, end - 1);
      if (nl >= start && nl > end - 1024 * 1024) end = nl + 1;
    }
    parts.push(buf.subarray(start, end));
    start = end;
  }
  return parts;
}

export async function sendFolderToHostArtifacts(
  kase: SendCase, folder: { id: string; name: string } | null, actor: CustodyActor & { id: string }, opts: { hostname?: string | null; notes?: string | null },
): Promise<SendResult> {
  const entries = await itemsUnder(kase.id, folder?.id ?? null);
  if (entries.length === 0) return fail(400, "This folder has no files.");
  const unhashed = entries.map((e) => notHashedYet(e.item)).find(Boolean);
  if (unhashed) return fail(409, unhashed);

  type Pending = { item: StoredItem; relPath: string; role: WinArtifactFileRole; profileName: string | null; provenance: string | null; manifestPath: string | null; log1?: StoredItem; log2?: StoredItem; usnMeta?: StoredItem };
  const byGroup = new Map<string, Pending>();
  const sidecars: { item: StoredItem; sidecar: "log1" | "log2" | "usn_metadata"; attachTo: string }[] = [];
  const logs: { item: StoredItem; relPath: string; label: string; gzip: boolean }[] = [];
  let manifest: ParsedCollectionManifest | null = null;
  let unsupported = 0;

  for (const { item, relPath: raw } of entries) {
    const relPath = collectorRelPath(raw, folder?.name ?? null);
    const c = classifyForUpload(relPath);
    if (c.kind === "manifest") {
      try {
        manifest = parseCollectionManifest(await fs.promises.readFile(await blobPath(item)));
      } catch (e) {
        return fail(400, `The collection manifest ${raw} could not be parsed: ${(e as Error).message}`);
      }
    } else if (c.kind === "artifact") {
      byGroup.set(c.groupKey, {
        item, relPath, role: c.role, profileName: c.profileName, provenance: c.provenance,
        manifestPath: /^(windows|linux|mac)artifacts\//i.test(relPath) ? relPath.replace(/^[^/]+\//, "") : null,
      });
    } else if (c.kind === "sidecar") {
      sidecars.push({ item, sidecar: c.sidecar, attachTo: c.attachTo });
    } else if (c.kind === "log") {
      if (item.sizeBytes > BigInt(0)) logs.push({ item, relPath, label: c.label, gzip: c.gzip });
    } else if (c.kind === "unsupported") {
      unsupported++;
    }
  }
  for (const s of sidecars) {
    const owner = byGroup.get(s.attachTo);
    if (!owner) continue;
    if (s.sidecar === "log1") owner.log1 = s.item;
    else if (s.sidecar === "log2") owner.log2 = s.item;
    else owner.usnMeta = s.item;
  }
  const pending = [...byGroup.values()];
  if (pending.length === 0 && logs.length === 0) {
    return fail(400, "No collector artifacts found in this folder. Choose the folder holding the collector's WindowsArtifacts, LinuxArtifacts or MacArtifacts folder (or that folder itself).");
  }

  const totalBytes = pending.reduce((s, p) => s + Number(p.item.sizeBytes), 0);
  const maxTotal = await getWinArtifactsMaxUploadBytes();
  if (totalBytes > maxTotal) {
    return fail(413, `The collection's artifacts total ${formatBytes(totalBytes)}, over the ${formatBytes(maxTotal)} limit for one collection (Settings > General).`);
  }

  let uploadId: string | null = null;
  if (pending.length > 0) {
    const upload = await prisma.windowsArtifactUpload.create({
      data: {
        hostname: opts.hostname ?? null,
        notes: [opts.notes, `From the Evidence Store folder /${folder ? folder.name : ""} (${pending.length} artifact files)`].filter(Boolean).join("\n"),
        collectionManifest: manifest ? (manifest.stored as unknown as object) : undefined,
        uploadedById: actor.id, organizationId: kase.organizationId, caseId: kase.id,
      },
    });
    uploadId = upload.id;
    const dir = await getWinArtifactsDir();
    await fs.promises.mkdir(dir, { recursive: true });
    const created: string[] = [];
    try {
      for (const p of pending) {
        const integrity = verifyAgainstManifest(manifest, p.manifestPath, p.item.sha256!);
        const row = await prisma.windowsArtifactFile.create({
          data: {
            uploadId: upload.id, role: p.role, filename: p.relPath, fileSize: p.item.sizeBytes, sha256: p.item.sha256!, status: "queued",
            profileName: p.profileName, provenance: p.provenance,
            journalMetadataText: p.usnMeta ? await fs.promises.readFile(await blobPath(p.usnMeta), "utf8") : null,
            manifestSha256: integrity.manifestSha256, integrityStatus: integrity.integrityStatus,
          },
        });
        const storagePath = path.join(dir, `${row.id}${path.extname(p.relPath)}`);
        await materialize(p.item, storagePath);
        let log1StoragePath: string | null = null;
        let log2StoragePath: string | null = null;
        if (p.log1) { log1StoragePath = path.join(dir, `${row.id}.log1`); await materialize(p.log1, log1StoragePath); }
        if (p.log2) { log2StoragePath = path.join(dir, `${row.id}.log2`); await materialize(p.log2, log2StoragePath); }
        await prisma.windowsArtifactFile.update({ where: { id: row.id }, data: { storagePath, log1StoragePath, log2StoragePath } });
        created.push(row.id);
      }
    } catch (e) {
      // Leave nothing half-built: the upload and the links made so far go.
      const rows = await prisma.windowsArtifactFile.findMany({ where: { uploadId: upload.id }, select: { storagePath: true, log1StoragePath: true, log2StoragePath: true } });
      for (const r of rows) for (const f of [r.storagePath, r.log1StoragePath, r.log2StoragePath]) if (f) await fs.promises.unlink(f).catch(() => {});
      await prisma.windowsArtifactUpload.delete({ where: { id: upload.id } }).catch(() => {});
      return fail(507, (e as Error).message);
    }
    // Queue only once every file exists (a job may read a sibling, as in the upload route).
    const queue = getWinArtifactsQueue();
    for (const id of created) {
      const job = await queue.add("process-winartifact-file", { winArtifactFileId: id });
      await prisma.windowsArtifactFile.update({ where: { id }, data: { jobId: job.id ?? null } });
    }
    for (const p of pending) await recordSent(p.item, actor, "host_artifacts", upload.id, { path: p.relPath });
  }

  // Linux/macOS collector logs go to Log Analysis in the same case, as from the upload page.
  let logsSent = 0;
  const logFailures: string[] = [];
  for (const l of logs) {
    try {
      let buf = await fs.promises.readFile(await blobPath(l.item));
      if (l.gzip) buf = zlib.gunzipSync(buf);
      const parts = splitAtLines(buf, LOG_PART_BYTES);
      const name = l.relPath.split("/").pop() ?? l.relPath;
      for (let i = 0; i < parts.length; i++) {
        const r = await createLogUpload({
          filename: parts.length > 1 ? `${name} (part ${i + 1} of ${parts.length})` : name,
          size: parts[i].length, read: async () => Buffer.from(parts[i]), sourceType: l.label,
          hostname: opts.hostname, notes: provenanceNote(l.item, `From the ${/^MacArtifacts\//i.test(l.relPath) ? "macOS" : "Linux"} collector folder: ${l.relPath}`),
          uploadedById: actor.id, kase,
        });
        if (r.ok) { logsSent++; await recordSent(l.item, actor, "log_analysis", r.upload.id, { part: parts.length > 1 ? i + 1 : undefined }); }
        else logFailures.push(`${name}: ${r.message}`);
      }
    } catch (e) {
      logFailures.push(`${l.relPath}: ${(e as Error).message}`);
    }
  }

  const detail = [
    pending.length ? `${pending.length} artifact file(s) queued` : null,
    logs.length ? `${logsSent} log part(s) sent to Log Analysis${logFailures.length ? `, ${logFailures.length} failed (${logFailures.slice(0, 3).join("; ")})` : ""}` : null,
    unsupported ? `${unsupported} recognized file(s) Core doesn't parse yet were skipped` : null,
  ].filter(Boolean).join("; ");
  if (!uploadId) return { ok: true, target: "log_analysis", uploadId: "", href: "/log-analysis", detail };
  return { ok: true, target: "host_artifacts", uploadId, href: `/host-artifacts/${uploadId}`, detail };
}
