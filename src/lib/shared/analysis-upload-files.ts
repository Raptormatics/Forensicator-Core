/**
 * Raw capture/image files kept on disk for PCAP and RAM Analysis: one file per
 * upload, named `<upload id><ext>` under getPcapDir()/getRamDir(). Deleting an
 * upload row used to leave its file behind; these helpers remove it, and sweep
 * the files earlier deletes orphaned.
 */
import fs from "fs";
import path from "path";
import { prisma } from "@/lib/db/prisma";
import { getPcapDir, getRamDir } from "@/lib/settings/system";

const UPLOAD_FILE = /^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(\.[A-Za-z0-9]{1,10})?$/;
const SWEEP_MIN_AGE_MS = 60 * 60 * 1000;

/**
 * Removes an upload's stored file. Only a file named after the upload itself is
 * touched, so a bad storagePath can never remove anything else. For a file sent
 * from the Evidence Store this removes the analysis's hardlink; the evidence
 * blob stays.
 */
export async function removeUploadFile(uploadId: string, storagePath: string | null | undefined): Promise<void> {
  if (!storagePath || !path.isAbsolute(storagePath)) return;
  const m = UPLOAD_FILE.exec(path.basename(storagePath));
  if (!m || m[1] !== uploadId) return;
  await fs.promises.unlink(storagePath).catch((e: NodeJS.ErrnoException) => {
    if (e.code !== "ENOENT") console.error(`[upload-files] could not remove ${storagePath}:`, e.message);
  });
}

async function sweepDir(dir: string): Promise<number> {
  let names: string[];
  try { names = await fs.promises.readdir(dir); } catch { return 0; }
  const candidates = new Map<string, string>();
  for (const name of names) {
    const m = UPLOAD_FILE.exec(name);
    if (m) candidates.set(path.join(dir, name), m[1]);
  }
  if (candidates.size === 0) return 0;

  const ids = [...new Set(candidates.values())];
  // Both tables, always: an admin may point PCAP and RAM at the same folder.
  const [pcap, ram] = await Promise.all([
    prisma.pcapUpload.findMany({ where: { id: { in: ids } }, select: { id: true } }),
    prisma.ramUpload.findMany({ where: { id: { in: ids } }, select: { id: true } }),
  ]);
  const live = new Set([...pcap, ...ram].map((r) => r.id));

  let removed = 0;
  const cutoff = Date.now() - SWEEP_MIN_AGE_MS;
  for (const [file, id] of candidates) {
    if (live.has(id)) continue;
    // Uploads create their row before writing the file, so a file with no row is
    // an orphan; the age check (ctime, which a hardlink updates) is a margin.
    const st = await fs.promises.lstat(file).catch(() => null);
    if (!st || !(st.isFile() || st.isSymbolicLink()) || st.ctimeMs > cutoff) continue; // symlinks: linked evidence
    await fs.promises.unlink(file).then(() => { removed++; }).catch(() => {});
  }
  return removed;
}

/** Removes PCAP/RAM files whose upload row no longer exists. Returns how many. */
export async function sweepOrphanAnalysisFiles(): Promise<number> {
  const [pcapDir, ramDir] = await Promise.all([getPcapDir(), getRamDir()]);
  let removed = await sweepDir(pcapDir);
  if (path.resolve(ramDir) !== path.resolve(pcapDir)) removed += await sweepDir(ramDir);
  return removed;
}
