/**
 * Background work on evidence, on its own BullMQ queue ("forensicator-evidence-jobs"):
 *
 *   hash_linked         hash a file linked from an evidence location
 *   copy_from_location  copy a file from an evidence location into the case's store
 *   collect             copy a file or folder out of a disk image into the case's store
 *   verify_image        read a whole disk image and compare with the hash stored in it
 *   store_files         file what a collector sent with an upload token (investigation ZIP,
 *                       host artifacts) into the case's store, linked to the copies the analyses
 *                       already have when on the same file system
 *   analyse_image       copy a Windows volume's artifacts out of a disk image (the collector's
 *                       -WINARTIFACTS set, src/lib/evidence/profiles/windows.json) into the
 *                       store, then send them to Host Artifacts and the event logs to Log Analysis
 *
 * Each job is an EvidenceJob row (status, progress, error) the UI polls. The queue and its
 * worker live here, not in src/lib/jobs/queues.ts and worker.ts, because the Enterprise
 * overlay replaces those two files; the worker is started from
 * winartifacts-staged-cleanup-worker.ts, which both versions of worker.ts start.
 */
import { Queue, Worker, type Job } from "bullmq";
import crypto from "crypto";
import fs from "fs";
import path from "path";
import type { EvidenceJob, Prisma } from "@prisma/client";
import { prisma } from "@/lib/db/prisma";
import { getRedisConnection } from "@/lib/jobs/redis";
import { chooseSource, formatBytes, logCustody, quotaProblem, scopeOf, type CustodyActor } from "./store";
import { itemFilePath } from "./item-file";
import { resolveInLocation } from "./locations";
import { ensureFolders, finalizeStoredItem } from "./finalize";
import { imageInfo, imageRequestFor, runImageRead } from "./image";
import { sendFolderToHostArtifacts, sendToLog } from "./send";

const QUEUE = "forensicator-evidence-jobs";

/** Limits for collecting a folder out of an image in one job. */
export const COLLECT_MAX_FILES = 20_000;

let queue: Queue | null = null;
function getQueue(): Queue {
  if (!queue) queue = new Queue(QUEUE, { connection: getRedisConnection() });
  return queue;
}

/** The evidence queue's Redis client (BullMQ's own ioredis), for small shared state. */
export async function evidenceRedis() {
  return getQueue().client;
}

export type JobActor = CustodyActor & { id: string };

/** Creates the job row and queues it. */
export async function createEvidenceJob(data: {
  caseId: string; organizationId: string | null; kind: string; itemId?: string | null;
  params: Record<string, unknown>; label: string; totalBytes?: bigint; actor: JobActor;
}): Promise<EvidenceJob> {
  const job = await prisma.evidenceJob.create({
    data: {
      caseId: data.caseId, organizationId: data.organizationId, kind: data.kind, itemId: data.itemId ?? null,
      params: { ...data.params, actor: data.actor } as Prisma.InputJsonValue,
      label: data.label.slice(0, 300), totalBytes: data.totalBytes ?? BigInt(0), createdById: data.actor.id,
    },
  });
  await getQueue().add(data.kind, { jobId: job.id }, { jobId: job.id, removeOnComplete: 1000, removeOnFail: 1000, attempts: 1 });
  return job;
}

class JobFailure extends Error {}

/** Throttled progress writes (every 2 s at most). */
function progress(jobId: string) {
  let last = 0;
  return async (doneBytes: number | bigint, force = false) => {
    const now = Date.now();
    if (!force && now - last < 2000) return;
    last = now;
    await prisma.evidenceJob.update({ where: { id: jobId }, data: { doneBytes: BigInt(doneBytes) } }).catch(() => {});
  };
}

type Hashes = { sha256: string; sha1: string; md5: string };

/** Streams `src` (optionally to `dest`), hashing it. */
async function hashFile(src: string, onBytes: (n: number) => Promise<void>, dest?: string): Promise<Hashes & { bytes: number }> {
  const h256 = crypto.createHash("sha256"), h1 = crypto.createHash("sha1"), h5 = crypto.createHash("md5");
  let bytes = 0;
  const out = dest ? await fs.promises.open(dest, "wx", 0o640) : null;
  try {
    for await (const chunk of fs.createReadStream(src, { highWaterMark: 4 * 1024 * 1024 })) {
      const b = chunk as Buffer;
      h256.update(b); h1.update(b); h5.update(b);
      if (out) await out.write(b);
      bytes += b.length;
      await onBytes(bytes);
    }
  } catch (e) {
    if (out) { await out.close().catch(() => {}); await fs.promises.unlink(dest!).catch(() => {}); }
    throw e;
  }
  if (out) await out.close();
  return { sha256: h256.digest("hex"), sha1: h1.digest("hex"), md5: h5.digest("hex"), bytes };
}

// ── hash_linked ──────────────────────────────────────────────────────────────

async function runHashLinked(job: EvidenceJob, actor: JobActor) {
  const item = await prisma.evidenceItem.findUnique({ where: { id: job.itemId! }, include: { location: true } });
  if (!item) throw new JobFailure("The item was deleted.");
  const file = await itemFilePath(item);
  await prisma.evidenceItem.update({ where: { id: item.id }, data: { hashStatus: "pending" } });
  const tick = progress(job.id);
  const h = await hashFile(file, (n) => tick(n));
  if (BigInt(h.bytes) !== item.sizeBytes) throw new JobFailure(`The file changed while it was hashed (${h.bytes} bytes read, ${item.sizeBytes} expected).`);
  const expected = item.expectedHash;
  const hashStatus = !expected ? "hashed" : [h.sha256, h.sha1, h.md5].includes(expected) ? "verified" : "mismatch";
  await prisma.$transaction(async (tx) => {
    await tx.evidenceItem.update({ where: { id: item.id }, data: { sha256: h.sha256, sha1: h.sha1, md5: h.md5, hashStatus } });
    await logCustody(tx, { itemId: item.id, caseId: item.caseId, action: "hashed", actor, details: { sha256: h.sha256, sha1: h.sha1, md5: h.md5 } });
    if (expected) await logCustody(tx, { itemId: item.id, caseId: item.caseId, action: hashStatus === "verified" ? "verified" : "hash_mismatch", actor, details: { expectedHash: expected } });
  });
  if (item.kind === "disk_image") await imageInfo(item, true).catch(() => {});
}

// ── copy_from_location ───────────────────────────────────────────────────────

async function runCopy(job: EvidenceJob, actor: JobActor) {
  const p = job.params as { locationId: string; path: string; folderId: string | null; name: string; expectedHash?: string | null };
  const loc = await prisma.evidenceLocation.findUnique({ where: { id: p.locationId } });
  if (!loc || !loc.enabled) throw new JobFailure("The evidence location was removed or disabled.");
  const src = await resolveInLocation(loc, p.path);
  const size = BigInt((await fs.promises.stat(src)).size);
  const chosen = await chooseSource(scopeOf(job.organizationId), size);
  if (!chosen.source) throw new JobFailure(chosen.reason);
  const staging = path.join(chosen.source.path, "staging", `job-${job.id}.partial`);
  await fs.promises.mkdir(path.dirname(staging), { recursive: true });
  await fs.promises.unlink(staging).catch(() => {});
  const tick = progress(job.id);
  const h = await hashFile(src, (n) => tick(n), staging);
  if (BigInt(h.bytes) !== size) { await fs.promises.unlink(staging).catch(() => {}); throw new JobFailure("The file changed while it was copied."); }
  const item = await finalizeStoredItem({
    source: chosen.source, staging, sizeBytes: size, hashes: h,
    caseId: job.caseId, organizationId: job.organizationId, folderId: p.folderId, filename: p.name,
    expectedHash: p.expectedHash ?? null, originalPath: null, addedById: actor.id, actor,
    addedDetails: { via: "copied from evidence location", location: loc.name, locationPath: p.path },
  });
  await prisma.evidenceJob.update({ where: { id: job.id }, data: { resultItemIds: [item.id] } });
}

// ── collect ──────────────────────────────────────────────────────────────────

async function runCollect(job: EvidenceJob, actor: JobActor) {
  const p = job.params as { volume: string; volumeLabel: string; path: string; stream?: string | null; isFolder: boolean; mft?: number };
  const image = await prisma.evidenceItem.findUnique({ where: { id: job.itemId! }, include: { blob: { include: { source: true } }, location: true } });
  if (!image) throw new JobFailure("The disk image was deleted.");
  const req = await imageRequestFor(image);
  const scope = scopeOf(job.organizationId);

  // Space for the whole job is checked when the plan (sizes) is known; a single file's size
  // was checked when the job was created.
  const estimate = job.totalBytes > BigInt(0) ? job.totalBytes : BigInt(1024 ** 3);
  const chosen = await chooseSource(scope, estimate);
  if (!chosen.source) throw new JobFailure(chosen.reason);
  const work = path.join(chosen.source.path, "staging", `job-${job.id}`);
  await fs.promises.rm(work, { recursive: true, force: true });
  await fs.promises.mkdir(work, { recursive: true });

  const parts = p.path.split("/").filter(Boolean);
  const base = ["Collected from " + image.name, p.volumeLabel, ...(p.isFolder ? parts : parts.slice(0, -1))];
  const leafName = (p.stream ? `${parts[parts.length - 1] ?? "root"}_${p.stream}` : parts[parts.length - 1]) ?? "root";
  const tick = progress(job.id);
  const created: string[] = [];
  let failure: Error | null = null;

  try {
    await runImageRead(
      { cmd: "extract", image: req, volume: p.volume, path: p.path, stream: p.stream ?? null, out: work, maxFiles: COLLECT_MAX_FILES, ...(p.mft !== undefined ? { mft: p.mft } : {}) },
      {
        onLine: async (line) => {
          if (failure) return;
          try {
            if (line.plan) {
              const plan = line.plan as { files: number; bytes: number };
              const total = BigInt(plan.bytes);
              await prisma.evidenceJob.update({ where: { id: job.id }, data: { totalBytes: total } });
              // This job's own reservation is in the usage figure now; check the rest.
              const over = await quotaProblem(scope, BigInt(0));
              if (over) throw new JobFailure(over);
              const room = await chooseSource(scope, total);
              if (!room.source) throw new JobFailure(room.reason);
            } else if (line.file) {
              const f = line.file as { rel: string; tmp: string; size: number } & Hashes;
              const relDirs = f.rel ? f.rel.split("/").slice(0, -1) : [];
              const name = f.rel ? f.rel.split("/").pop()! : leafName;
              const folderId = await ensureFolders(job.caseId, null, [...base, ...relDirs], actor.id);
              // No leading slash: "/" + inside below (a single file's p.path already starts with one).
              const inside = [...parts, ...(f.rel ? f.rel.split("/") : [])].join("/");
              const item = await finalizeStoredItem({
                source: chosen.source!, staging: path.join(work, f.tmp), sizeBytes: BigInt(f.size),
                hashes: { sha256: f.sha256, sha1: f.sha1, md5: f.md5 },
                caseId: job.caseId, organizationId: job.organizationId, folderId, filename: name,
                originalPath: `${p.volumeLabel}/${inside}${p.stream ? `:${p.stream}` : ""}`, addedById: actor.id, actor,
                addedDetails: { via: p.mft !== undefined ? "recovered deleted file from disk image" : "collected from disk image", image: image.name, imageItemId: image.id, imageSha256: image.sha256, volume: p.volume, path: "/" + inside, stream: p.stream ?? null, ...(p.mft !== undefined ? { mftRecord: p.mft } : {}) },
                derivedFromId: image.id,
                derivedFrom: { imageName: image.name, imageSha256: image.sha256, volume: p.volume, volumeLabel: p.volumeLabel, path: "/" + inside, stream: p.stream ?? null },
              });
              created.push(item.id);
              if (!p.isFolder) await tick(f.size, true);
            } else if (typeof line.progress === "number") {
              await tick(line.progress as number);
            }
          } catch (e) {
            failure = e as Error;
            throw e;
          }
        },
      },
    );
  } finally {
    await fs.promises.rm(work, { recursive: true, force: true }).catch(() => {});
    if (created.length) await prisma.evidenceJob.update({ where: { id: job.id }, data: { resultItemIds: created } });
  }
  if (failure) throw failure;
  await logCustody(prisma, {
    itemId: image.id, caseId: job.caseId, action: "collected", actor,
    details: { volume: p.volume, path: "/" + parts.join("/"), stream: p.stream ?? null, files: created.length, itemIds: created.slice(0, 50) },
  });
}

// ── verify_image ─────────────────────────────────────────────────────────────

async function runVerify(job: EvidenceJob, actor: JobActor) {
  const image = await prisma.evidenceItem.findUnique({ where: { id: job.itemId! }, include: { blob: { include: { source: true } }, location: true } });
  if (!image) throw new JobFailure("The disk image was deleted.");
  const req = await imageRequestFor(image);
  const tick = progress(job.id);
  const r = await runImageRead({ cmd: "hash", image: req }, { onLine: async (l) => { if (typeof l.progress === "number") await tick(l.progress); } }) as
    { bytes: number; md5: string; sha1: string; sha256: string; stored: Record<string, string> };
  const stored = r.stored ?? {};
  const compared = Object.entries(stored).filter(([k]) => k === "md5" || k === "sha1" || k === "sha256");
  const mismatched = compared.filter(([k, v]) => (r as unknown as Record<string, string>)[k] !== v.toLowerCase()).map(([k]) => k);
  const status = compared.length === 0 ? "computed" : mismatched.length ? "mismatch" : "verified";
  const result = { status, md5: r.md5, sha1: r.sha1, sha256: r.sha256, stored, mismatched, bytes: r.bytes, at: new Date().toISOString() };
  await prisma.$transaction(async (tx) => {
    await tx.evidenceItem.update({ where: { id: image.id }, data: { imageVerify: result as Prisma.InputJsonValue } });
    await logCustody(tx, {
      itemId: image.id, caseId: image.caseId, actor,
      action: status === "verified" ? "image_verified" : status === "mismatch" ? "image_hash_mismatch" : "image_hashed",
      details: result,
    });
  });
}

// ── analyse_image ────────────────────────────────────────────────────────────

/** Per-file limit: a bigger file (a huge Windows.edb) is skipped and listed in the result. */
export const ANALYSE_MAX_FILE_BYTES = 8 * 1024 ** 3;

type ProfileRule = { label: string; src: string; dest: string; stream?: string; nonsparse?: boolean; minBytes?: number; name?: string };
type ShadowCopy = { id: string; index: number; created: string | null };
type AnalyseVolume = { id: string; label?: string | null; fs?: string | null; windows?: boolean; shadowCopies?: ShadowCopy[] };

export type AnalyseOs = "windows" | "linux" | "macos";

/** The rules for an OS: src/lib/evidence/profiles/<os>.json, mirroring that OS's collector. */
export function profileRules(os: AnalyseOs): ProfileRule[] {
  const file = path.join(process.cwd(), "src", "lib", "evidence", "profiles", `${os}.json`);
  return (JSON.parse(fs.readFileSync(file, "utf8")) as { rules: ProfileRule[] }).rules;
}

const HIVE_RULE = "Windows/System32/config/(?P<f>SYSTEM|SOFTWARE|SECURITY|SAM|DEFAULT)(?P<s>|\\.LOG1|\\.LOG2)";

async function runAnalyse(job: EvidenceJob, actor: JobActor) {
  const p = job.params as { volume: string; volumeLabel: string; includeShadowHives: boolean; hostname: string | null; folderName: string; os?: AnalyseOs };
  const os: AnalyseOs = p.os ?? "windows";
  const image = await prisma.evidenceItem.findUnique({ where: { id: job.itemId! }, include: { blob: { include: { source: true } }, location: true } });
  if (!image) throw new JobFailure("The disk image was deleted.");
  const req = await imageRequestFor(image);
  const info = await imageInfo(image);
  const vol = (info.volumes as AnalyseVolume[]).find((v) => v.id === p.volume.split(".")[0]);
  if (!vol) throw new JobFailure(`No volume ${p.volume} in the image.`);
  const scope = scopeOf(job.organizationId);
  const kase = { id: job.caseId, organizationId: job.organizationId };

  // What to extract: the live volume with the Windows profile, and optionally the machine
  // hives of each shadow copy, as historical hives the registry parsers already take.
  const passes: { volume: string; rules: ProfileRule[]; what: string }[] = [{ volume: p.volume, rules: profileRules(os), what: "live volume" }];
  if (p.includeShadowHives && os === "windows") {
    for (const sc of vol.shadowCopies ?? []) {
      const when = (sc.created ?? "").replace(/[-:]/g, "").replace("T", "_").slice(0, 13) || `n${sc.index}`;
      passes.push({
        volume: sc.id, what: `shadow copy ${sc.index}`,
        rules: [{ label: "Shadow copy hives", src: HIVE_RULE, dest: `WindowsArtifacts/Registry/Historical/VSS${sc.index}_${when}/{f}{s}` }],
      });
    }
  }

  const baseFolderId = await ensureFolders(job.caseId, null, [p.folderName], actor.id);
  const tick = progress(job.id);
  const created: { id: string; rel: string }[] = [];
  const byLabel: Record<string, number> = {};
  const skipped: unknown[] = [];
  let totalPlanned = BigInt(0), doneBefore = 0;

  for (const pass of passes) {
    const chosen = await chooseSource(scope, BigInt(1024 ** 3));
    if (!chosen.source) throw new JobFailure(chosen.reason);
    const work = path.join(chosen.source.path, "staging", `job-${job.id}-${pass.volume}`);
    await fs.promises.rm(work, { recursive: true, force: true });
    await fs.promises.mkdir(work, { recursive: true });
    let failure: Error | null = null;
    try {
      await runImageRead(
        { cmd: "extract_profile", image: req, volume: pass.volume, rules: pass.rules, out: work, maxFileBytes: ANALYSE_MAX_FILE_BYTES },
        {
          onLine: async (line) => {
            if (failure) return;
            try {
              if (line.plan) {
                const plan = line.plan as { files: number; bytes: number; byLabel: Record<string, number>; skipped: unknown[] };
                totalPlanned += BigInt(plan.bytes);
                for (const [k, v] of Object.entries(plan.byLabel)) byLabel[k] = (byLabel[k] ?? 0) + v;
                skipped.push(...plan.skipped.map((x) => ({ ...(x as object), from: pass.what })));
                await prisma.evidenceJob.update({ where: { id: job.id }, data: { totalBytes: totalPlanned } });
                const over = await quotaProblem(scope, BigInt(0));
                if (over) throw new JobFailure(over);
                const room = await chooseSource(scope, BigInt(plan.bytes));
                if (!room.source) throw new JobFailure(room.reason);
              } else if (line.file) {
                const f = line.file as { rel: string; src: string; tmp: string; size: number; label: string } & Hashes;
                const parts = f.rel.split("/");
                const folderId = await ensureFolders(job.caseId, baseFolderId, parts.slice(0, -1), actor.id);
                const item = await finalizeStoredItem({
                  source: chosen.source!, staging: path.join(work, f.tmp), sizeBytes: BigInt(f.size),
                  hashes: { sha256: f.sha256, sha1: f.sha1, md5: f.md5 },
                  caseId: job.caseId, organizationId: job.organizationId, folderId, filename: parts[parts.length - 1],
                  originalPath: `${pass.volume}:${f.src}`, addedById: actor.id, actor,
                  addedDetails: { via: "extracted from disk image (Analyse image)", image: image.name, imageItemId: image.id, imageSha256: image.sha256, volume: pass.volume, path: f.src, artifact: f.label },
                  derivedFromId: image.id,
                  derivedFrom: { imageName: image.name, imageSha256: image.sha256, volume: pass.volume, volumeLabel: `${p.volumeLabel}${pass.volume !== p.volume ? ` (${pass.what})` : ""}`, path: f.src, stream: null },
                });
                created.push({ id: item.id, rel: f.rel });
              } else if (typeof line.progress === "number") {
                await tick(doneBefore + (line.progress as number));
              } else if (line.skippedFile) {
                skipped.push({ ...(line.skippedFile as object), from: pass.what });
              }
            } catch (e) {
              failure = e as Error;
              throw e;
            }
          },
        },
      );
    } finally {
      await fs.promises.rm(work, { recursive: true, force: true }).catch(() => {});
      await prisma.evidenceJob.update({ where: { id: job.id }, data: { resultItemIds: created.map((c) => c.id) } }).catch(() => {});
    }
    if (failure) throw failure;
    doneBefore = Number(totalPlanned);
  }
  if (created.length === 0) throw new JobFailure("No artifacts were found on this volume.");

  // Host Artifacts: the WindowsArtifacts folder, through the collector-folder intake.
  const notes = `Extracted from disk image ${image.name} (${p.volumeLabel}) by Analyse image. Evidence Store folder: /${p.folderName}`;
  const host = await sendFolderToHostArtifacts(kase, { id: baseFolderId!, name: p.folderName }, actor, { hostname: p.hostname, notes });
  // Windows event logs: one Log Analysis upload each. (Linux and macOS logs went to Log
  // Analysis with the folder send above, as from the collector's upload page.)
  const evtx = created.filter((c) => c.rel.startsWith("EVTX/"));
  const logs: { name: string; uploadId?: string; error?: string }[] = [];
  for (const e of evtx) {
    const item = await prisma.evidenceItem.findUnique({ where: { id: e.id }, include: { blob: { include: { source: true } }, location: true } });
    if (!item) continue;
    try {
      const r = await sendToLog(item, kase, actor, { hostname: p.hostname, notes: `Extracted from disk image ${image.name} (${p.volumeLabel})` });
      logs.push(r.ok ? { name: item.name, uploadId: r.uploadId } : { name: item.name, error: r.error });
    } catch (err) {
      logs.push({ name: item.name, error: (err as Error).message });
    }
  }
  const result = {
    folderId: baseFolderId, folderName: p.folderName, files: created.length, bytes: totalPlanned.toString(), byLabel,
    skipped: skipped.slice(0, 200),
    hostArtifacts: host.ok ? { uploadId: host.uploadId, href: host.href, detail: host.detail ?? null } : { error: host.error },
    logAnalysis: { sent: logs.filter((l) => l.uploadId).length, failed: logs.filter((l) => l.error) },
  };
  await prisma.evidenceJob.update({ where: { id: job.id }, data: { result: result as Prisma.InputJsonValue } });
  await logCustody(prisma, {
    itemId: image.id, caseId: job.caseId, action: "analysed", actor,
    details: { volume: p.volume, shadowCopies: passes.length - 1, files: created.length, hostArtifactsUploadId: host.ok ? host.uploadId : null, logUploads: result.logAnalysis.sent, folder: p.folderName },
  });
  if (!host.ok) throw new JobFailure(`The artifacts were extracted into /${p.folderName}, but Host Artifacts refused them: ${host.error}`);
}

// ── store_files ──────────────────────────────────────────────────────────────

/** One file for store_files: an existing file (linked, or copied across file systems; with
 *  `move`, renamed into the store), or text. `rel` is its path under the base folders. */
export type StoreFileEntry = { rel: string; path?: string; move?: boolean; text?: string };

async function runStoreFiles(job: EvidenceJob, actor: JobActor) {
  const p = job.params as { entries: StoreFileEntry[]; baseFolders: string[]; via: string; details?: Record<string, unknown> };
  const scope = scopeOf(job.organizationId);
  const over = await quotaProblem(scope, BigInt(0));
  if (over) throw new JobFailure(over);
  const chosen = await chooseSource(scope, job.totalBytes);
  if (!chosen.source) throw new JobFailure(chosen.reason);
  const staging = path.join(chosen.source.path, "staging");
  await fs.promises.mkdir(staging, { recursive: true });
  const base = await ensureFolders(job.caseId, null, p.baseFolders, actor.id);
  const tick = progress(job.id);
  const created: string[] = [];
  const failed: { rel: string; error: string }[] = [];
  let done = 0;
  for (const [n, e] of p.entries.entries()) {
    const tmp = path.join(staging, `job-${job.id}-${n}.partial`);
    try {
      await fs.promises.unlink(tmp).catch(() => {});
      if (e.text !== undefined) {
        await fs.promises.writeFile(tmp, e.text, { mode: 0o640 });
      } else if (e.move) {
        await fs.promises.rename(e.path!, tmp).catch(async () => { await fs.promises.copyFile(e.path!, tmp); await fs.promises.unlink(e.path!); });
      } else {
        // A second name for the analysis's own file: no extra space when on the same file system.
        await fs.promises.link(e.path!, tmp).catch(() => fs.promises.copyFile(e.path!, tmp));
      }
      const h = await hashFile(tmp, async () => {});
      const parts = e.rel.split("/").filter(Boolean);
      const folderId = await ensureFolders(job.caseId, base, parts.slice(0, -1), actor.id);
      const item = await finalizeStoredItem({
        source: chosen.source, staging: tmp, sizeBytes: BigInt(h.bytes), hashes: h,
        caseId: job.caseId, organizationId: job.organizationId, folderId, filename: parts[parts.length - 1],
        originalPath: e.rel, addedById: actor.id, actor,
        addedDetails: { via: p.via, ...(p.details ?? {}), path: e.rel },
      });
      created.push(item.id);
      done += h.bytes;
      await tick(done);
    } catch (err) {
      await fs.promises.unlink(tmp).catch(() => {});
      failed.push({ rel: e.rel, error: (err as Error).message });
    }
  }
  await prisma.evidenceJob.update({ where: { id: job.id }, data: { resultItemIds: created, result: { stored: created.length, failed: failed.slice(0, 100) } as Prisma.InputJsonValue } });
  if (created.length === 0 && failed.length) throw new JobFailure(`No file could be stored: ${failed[0].rel}: ${failed[0].error}`);
}

// ── Worker ───────────────────────────────────────────────────────────────────

async function processJob(bull: Job<{ jobId: string }>) {
  const job = await prisma.evidenceJob.findUnique({ where: { id: bull.data.jobId } });
  if (!job || job.status !== "queued") return;
  await prisma.evidenceJob.update({ where: { id: job.id }, data: { status: "running" } });
  const actor = (job.params as { actor: JobActor }).actor;
  try {
    if (job.kind === "hash_linked") await runHashLinked(job, actor);
    else if (job.kind === "copy_from_location") await runCopy(job, actor);
    else if (job.kind === "collect") await runCollect(job, actor);
    else if (job.kind === "verify_image") await runVerify(job, actor);
    else if (job.kind === "analyse_image") await runAnalyse(job, actor);
    else if (job.kind === "store_files") await runStoreFiles(job, actor);
    else throw new JobFailure(`Unknown job kind ${job.kind}`);
    const fresh = await prisma.evidenceJob.findUnique({ where: { id: job.id }, select: { totalBytes: true } });
    await prisma.evidenceJob.update({ where: { id: job.id }, data: { status: "done", doneBytes: fresh?.totalBytes ?? BigInt(0), finishedAt: new Date() } });
  } catch (e) {
    const message = (e as Error).message || String(e);
    console.error(`[evidence-jobs] ${job.kind} ${job.id} failed:`, message);
    await prisma.evidenceJob.update({ where: { id: job.id }, data: { status: "failed", error: message.slice(0, 2000), finishedAt: new Date() } });
    if (job.kind === "hash_linked" && job.itemId) {
      await prisma.evidenceItem.updateMany({ where: { id: job.itemId, sha256: null }, data: { hashStatus: "failed" } });
    }
  }
}

/** Started once per worker process. Jobs left "running" by a stopped worker are marked
 *  failed; "queued" ones are queued again (a no-op if Redis still has them). */
export function startEvidenceJobWorker(): Worker {
  const worker = new Worker<{ jobId: string }>(QUEUE, processJob, { connection: getRedisConnection(), concurrency: 2 });
  worker.on("error", (err) => console.error("[evidence-jobs-worker]", err));
  (async () => {
    const stuck = await prisma.evidenceJob.findMany({ where: { status: "running" }, select: { id: true, kind: true, itemId: true } });
    for (const s of stuck) {
      await prisma.evidenceJob.update({ where: { id: s.id }, data: { status: "failed", error: "Interrupted: the worker restarted while this was running. Start it again.", finishedAt: new Date() } });
      if (s.kind === "hash_linked" && s.itemId) await prisma.evidenceItem.updateMany({ where: { id: s.itemId, sha256: null }, data: { hashStatus: "failed" } });
    }
    const queued = await prisma.evidenceJob.findMany({ where: { status: "queued" }, select: { id: true, kind: true } });
    for (const q of queued) await getQueue().add(q.kind, { jobId: q.id }, { jobId: q.id, removeOnComplete: 1000, removeOnFail: 1000, attempts: 1 });
  })().catch((e) => console.error("[evidence-jobs-worker] startup", e));
  return worker;
}

export function jobSummary(j: EvidenceJob) {
  return {
    id: j.id, kind: j.kind, status: j.status, label: j.label, itemId: j.itemId, error: j.error,
    totalBytes: j.totalBytes.toString(), doneBytes: j.doneBytes.toString(), resultItemIds: j.resultItemIds, result: j.result,
    createdAt: j.createdAt, finishedAt: j.finishedAt,
    progressText: j.totalBytes > BigInt(0) ? `${formatBytes(j.doneBytes)} of ${formatBytes(j.totalBytes)}` : j.doneBytes > BigInt(0) ? formatBytes(j.doneBytes) : null,
  };
}
