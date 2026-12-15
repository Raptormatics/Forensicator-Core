/**
 * Collector uploads into the Evidence Store. When the collector sends a collection with an
 * upload token (fut_…), what Core received is also filed in the case's store under
 * "Collector uploads/<hostname>/<token label>/" with hashes and a chain of custody, by a
 * store_files job. A problem storing it (quota, space) fails only that job: the analyses the
 * collector's upload created are never affected.
 */
import fs from "fs";
import path from "path";
import crypto from "crypto";
import type { NextRequest } from "next/server";
import type { UploadAuth } from "@/lib/auth/upload-token";
import { chooseSource, requestIp, scopeOf } from "./store";
import { createEvidenceJob, type StoreFileEntry } from "./jobs";

export function collectorFolders(auth: UploadAuth, hostname: string | null): string[] {
  const clean = (s: string) => s.replace(/[\/\\\x00-\x1f]/g, "_").slice(0, 200) || "_";
  return ["Collector uploads", clean(hostname || "Unknown host"), clean(auth.token!.label || auth.token!.tokenPrefix)];
}

export async function queueCollectorStore(
  req: NextRequest, auth: UploadAuth, kase: { id: string; organizationId: string | null }, hostname: string | null,
  entries: StoreFileEntry[], totalBytes: bigint, what: string,
): Promise<{ queued: true; folder: string } | { queued: false; reason: string }> {
  if (!auth.token || entries.length === 0) return { queued: false, reason: "not a collector upload" };
  try {
    const folders = collectorFolders(auth, hostname);
    const actor = { id: auth.actor.id, email: `upload token "${auth.token.label}" (${auth.token.tokenPrefix}…)`, ip: requestIp(req.headers) };
    await createEvidenceJob({
      caseId: kase.id, organizationId: kase.organizationId, kind: "store_files", totalBytes, actor,
      params: { entries, baseFolders: folders, via: "collector upload", details: { uploadToken: auth.token.tokenPrefix, tokenLabel: auth.token.label, hostname } },
      label: `Store ${what} from ${hostname ?? "the collector"} (${entries.length} file${entries.length === 1 ? "" : "s"})`,
    });
    return { queued: true, folder: "/" + folders.join("/") };
  } catch (e) {
    console.error("[collector-store]", e);
    return { queued: false, reason: (e as Error).message };
  }
}

/** Writes bytes the request already holds (an investigation ZIP) into store staging, for a
 *  store_files entry with move: true. */
export async function stageBuffer(organizationId: string | null, buffer: Buffer): Promise<string | null> {
  const chosen = await chooseSource(scopeOf(organizationId), BigInt(buffer.length));
  if (!chosen.source) return null;
  const file = path.join(chosen.source.path, "staging", `collector-${crypto.randomUUID()}.partial`);
  await fs.promises.mkdir(path.dirname(file), { recursive: true });
  await fs.promises.writeFile(file, buffer, { mode: 0o640 });
  return file;
}
