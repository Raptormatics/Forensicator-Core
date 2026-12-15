/**
 * Disk images in the Evidence Store: which format an item is, which files make it up
 * (E01/E02/…, .001/.002/…, VMDK extents) and running image-read.py (libyal) against them.
 *
 * Segments are found next to the item: in the same store folder for stored items (blobs
 * are named by hash, so the helper gets each file's path and its item name), or in the same
 * directory of the evidence location for linked items.
 */
import { spawn } from "child_process";
import fs from "fs";
import path from "path";
import type { Prisma } from "@prisma/client";
import { prisma } from "@/lib/db/prisma";
import { getWinArtifactsSystemPythonPath } from "@/lib/settings/system";
import { itemFilePath, type ItemWithFile } from "./item-file";
import { resolveInLocation } from "./locations";
import { readHead } from "./finalize";
import { volumeKeys } from "./volume-keys";

export type ImageFormat = "ewf" | "raw" | "vmdk" | "vhdi" | "qcow";
export type Segment = { path: string; name: string };

export class ImageError extends Error {
  constructor(message: string, readonly status = 422) { super(message); }
}

const SCRIPT = path.join(process.cwd(), "src", "lib", "evidence", "image-read.py");

const EWF_SEGMENT = /\.(E|Ex|L|Lx|S)([0-9]{2}|[A-Z]{2})$/i;
const SPLIT_RAW = /\.(\d{3})$/;

/** The image format of an item, or null when it isn't a disk image this can read. */
export async function imageFormat(item: ItemWithFile): Promise<ImageFormat | null> {
  if (item.kind !== "disk_image") return null;
  const name = item.name;
  let head: Buffer | null = null;
  try { head = await readHead(await itemFilePath(item)); } catch { /* fall back to the name */ }
  const ascii = head ? head.subarray(0, 8).toString("latin1") : "";
  if (ascii.startsWith("EVF") || ascii.startsWith("LVF")) return "ewf";
  if (ascii.startsWith("KDMV") || ascii.startsWith("# Disk D")) return "vmdk";
  if (ascii.startsWith("vhdxfile") || ascii.startsWith("conectix")) return "vhdi";
  if (ascii.startsWith("QFI\xfb")) return "qcow";
  if (/\.(e01|ex01|s01)$/i.test(name)) return "ewf";
  if (/\.vmdk$/i.test(name)) return "vmdk";
  if (/\.(vhd|vhdx)$/i.test(name)) return "vhdi";
  if (/\.qcow2?$/i.test(name)) return "qcow";
  if (/\.(dd|img|raw|bin|001)$/i.test(name)) return "raw";
  return null;
}

type Sibling = { name: string; path: () => Promise<string> };

/** Files in the same folder as the item (store) or directory (location), by name. */
async function siblings(item: ItemWithFile): Promise<Sibling[]> {
  if (item.storage === "linked") {
    const loc = item.location ?? await prisma.evidenceLocation.findUniqueOrThrow({ where: { id: item.locationId! } });
    const dirRel = path.posix.dirname(item.locationPath ?? "");
    const dirAbs = await resolveInLocation(loc, dirRel === "." ? "" : dirRel);
    const names = await fs.promises.readdir(dirAbs);
    return names.map((n) => ({ name: n, path: () => resolveInLocation(loc, path.posix.join(dirRel === "." ? "" : dirRel, n)) }));
  }
  const rows = await prisma.evidenceItem.findMany({
    where: { caseId: item.caseId, folderId: item.folderId, storage: "stored" },
    include: { blob: { include: { source: true } } },
  });
  return rows.map((r) => ({ name: r.name, path: () => itemFilePath(r) }));
}

/** The files that make up the image, first segment first. */
export async function imageSegments(item: ItemWithFile, format: ImageFormat): Promise<Segment[]> {
  const self: Segment = { path: await itemFilePath(item), name: item.name };
  if (format === "ewf") {
    const m = EWF_SEGMENT.exec(item.name);
    if (!m) return [self];
    if (!/^(01)$/i.test(m[2])) throw new ImageError(`${item.name} is not the first segment. Open the .${m[1]}01 file of this image.`);
    const stem = item.name.slice(0, m.index);
    const letter = m[1].toLowerCase();
    const parts = (await siblings(item)).filter((s) => {
      const mm = EWF_SEGMENT.exec(s.name);
      return mm && s.name.slice(0, mm.index) === stem && mm[1].toLowerCase() === letter;
    });
    // .E01…E99, then .EAA…: numbers sort before letters.
    parts.sort((a, b) => {
      const x = EWF_SEGMENT.exec(a.name)![2].toUpperCase(), y = EWF_SEGMENT.exec(b.name)![2].toUpperCase();
      const dx = /^\d/.test(x), dy = /^\d/.test(y);
      return dx !== dy ? (dx ? -1 : 1) : x.localeCompare(y);
    });
    return Promise.all(parts.map(async (p) => ({ name: p.name, path: await p.path() })));
  }
  if (format === "raw") {
    const m = SPLIT_RAW.exec(item.name);
    if (!m) return [self];
    if (m[1] !== "001") throw new ImageError(`${item.name} is not the first part. Open the .001 file of this image.`);
    const stem = item.name.slice(0, m.index);
    const parts = (await siblings(item))
      .filter((s) => { const mm = SPLIT_RAW.exec(s.name); return mm && s.name.slice(0, mm.index) === stem; })
      .sort((a, b) => a.name.localeCompare(b.name));
    // Stop at the first gap (.001 .002 .004 → the first two).
    const run: Sibling[] = [];
    for (const [i, p] of parts.entries()) { if (p.name !== `${stem}.${String(i + 1).padStart(3, "0")}`) break; run.push(p); }
    return Promise.all(run.map(async (p) => ({ name: p.name, path: await p.path() })));
  }
  if (format === "vmdk") {
    // The helper matches the extent names in the descriptor against these.
    const others = (await siblings(item)).filter((s) => s.name !== item.name && /\.vmdk$/i.test(s.name));
    return [self, ...(await Promise.all(others.map(async (p) => ({ name: p.name, path: await p.path() }))))];
  }
  return [self];
}

/** Runs image-read.py with one request; returns its final JSON object. `onLine` receives
 *  the progress/file lines of extract and hash. */
export async function runImageRead(
  request: Record<string, unknown>,
  opts: { timeoutMs?: number; onLine?: (line: Record<string, unknown>) => void | Promise<void> } = {},
): Promise<Record<string, unknown>> {
  const python = await getWinArtifactsSystemPythonPath();
  return new Promise((resolve, reject) => {
    // The request goes in on stdin: it can carry BitLocker keys, which must not be visible
    // in the process list.
    const child = spawn(python, [SCRIPT], { stdio: ["pipe", "pipe", "pipe"] });
    child.stdin.on("error", () => {});
    child.stdin.end(JSON.stringify(request));
    let buf = "", stderr = "", last: Record<string, unknown> | null = null;
    let chain = Promise.resolve();
    const timer = opts.timeoutMs ? setTimeout(() => { child.kill("SIGKILL"); reject(new ImageError("Reading the image took too long.", 504)); }, opts.timeoutMs) : null;
    child.stdout.on("data", (d: Buffer) => {
      buf += d.toString();
      let nl: number;
      while ((nl = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line) continue;
        let obj: Record<string, unknown>;
        try { obj = JSON.parse(line); } catch { continue; }
        last = obj;
        if (opts.onLine && ("progress" in obj || "file" in obj || "plan" in obj)) {
          const cb = opts.onLine;
          // A failing callback (quota, storage) stops the reader rather than letting it
          // extract the rest for nothing.
          chain = chain.then(() => cb(obj)).catch((e) => { child.kill("SIGKILL"); throw e; });
        }
      }
    });
    child.stderr.on("data", (d: Buffer) => { stderr += d.toString(); if (stderr.length > 20000) stderr = stderr.slice(-20000); });
    child.on("error", (e) => { if (timer) clearTimeout(timer); reject(new ImageError(`Could not run the image reader (${python}): ${e.message}`, 500)); });
    child.on("close", async (code) => {
      if (timer) clearTimeout(timer);
      try { await chain; } catch (e) { reject(e); return; }
      const result = last as Record<string, unknown> | null;
      if (result && typeof result.error === "string") { reject(new ImageError(result.error)); return; }
      if (code !== 0 || !result) {
        reject(new ImageError(`The image reader stopped unexpectedly${code !== null ? ` (exit ${code})` : ""}${stderr ? `: ${stderr.trim().split("\n").slice(-1)[0].slice(0, 300)}` : ""}.`, 500));
        return;
      }
      resolve(result);
    });
  });
}

/** Format and segments, or an ImageError explaining why this item can't be opened. */
export async function imageRequestFor(item: ItemWithFile): Promise<{ format: ImageFormat; segments: Segment[]; keys?: Record<string, unknown> }> {
  const format = await imageFormat(item);
  if (!format) throw new ImageError("This item is not a disk image the explorer can open (E01, raw/dd, split raw, VMDK, VHD/VHDX, QCOW2).");
  const keys = await volumeKeys(item.id);
  return { format, segments: await imageSegments(item, format), ...(Object.keys(keys).length ? { keys } : {}) };
}

export type ImageInfo = Record<string, unknown> & { format: ImageFormat; mediaSize: number; volumes: unknown[]; segmentNames: string[]; infoVersion?: number };

/** Raised when "info" learns something new (2: Windows volumes and shadow copies), so
 *  cached info from before is read again. */
const INFO_VERSION = 3; // 3: OS per volume, LVM logical volumes, BitLocker details

/** The image's format, size, partitions and file systems; cached on the item after the first
 *  read unless `refresh`. */
export async function imageInfo(item: ItemWithFile, refresh = false): Promise<ImageInfo> {
  // While a BitLocker volume is unlocked, info shows what is inside it: read it fresh, and
  // keep the cached copy as the locked view (what anyone sees without the key).
  const unlocked = Object.keys(await volumeKeys(item.id)).length > 0;
  if (!refresh && !unlocked && item.imageInfo && typeof item.imageInfo === "object" && (item.imageInfo as ImageInfo).infoVersion === INFO_VERSION) return item.imageInfo as ImageInfo;
  const req = await imageRequestFor(item);
  const info = { ...(await runImageRead({ cmd: "info", image: req }, { timeoutMs: 120_000 })), segmentNames: req.segments.map((s) => s.name), infoVersion: INFO_VERSION } as ImageInfo;
  if (!unlocked) await prisma.evidenceItem.update({ where: { id: item.id }, data: { imageInfo: info as unknown as Prisma.InputJsonValue } });
  return info;
}
