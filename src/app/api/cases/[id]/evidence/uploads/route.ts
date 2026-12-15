/**
 * POST /api/cases/[id]/evidence/uploads
 *   { filename, totalBytes, folderId?, relativePath?, expectedHash? }
 * Starts a resumable upload into the case's Evidence Store. Checks the organization's quota
 * (uploads in progress count with their full size) and picks the storage source with the
 * most room. Chunks then go to PUT /api/evidence/uploads/[uploadId]/chunk?offset=<n>.
 */
import { NextRequest, NextResponse } from "next/server";
import fs from "fs";
import path from "path";
import { prisma } from "@/lib/db/prisma";
import { evidenceActor, caseFor, folderFor } from "@/lib/evidence/access";
import { guardCaseOpen } from "@/lib/cases/case-lock";
import { getRamChunkSize } from "@/lib/settings/system";
import {
  UPLOAD_TTL_MS, absolutePath, chooseSource, cleanName, normalizeExpectedHash, quotaProblem, scopeOf, sweepExpiredEvidenceUploads,
} from "@/lib/evidence/store";
import { startHashers } from "@/lib/evidence/upload-hash";
import { withSessionLock } from "@/lib/shared/chunked-upload-state";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ id: string }> };

/** "Disk/E01/host.E02" → ["Disk", "E01"] (the folders under the chosen one); null if unsafe. */
function relativeFolders(raw: unknown, filename: string): string[] | null {
  if (raw === undefined || raw === null || raw === "") return [];
  if (typeof raw !== "string" || raw.length > 4096) return null;
  const parts = raw.split(/[\\/]+/).filter(Boolean);
  if (parts.length === 0 || parts.length > 32 || parts[parts.length - 1] !== filename) return null;
  const folders = parts.slice(0, -1);
  return folders.every((p) => cleanName(p) === p) ? folders : null;
}

export async function POST(req: NextRequest, props: Params) {
  const { id } = await props.params;
  const who = await evidenceActor(req, { write: true });
  if (who instanceof NextResponse) return who;
  const kase = await caseFor(who.actor, id);
  if (kase instanceof NextResponse) return kase;
  const closed = await guardCaseOpen({ caseId: kase.id }, "adding evidence");
  if (closed) return closed;

  const body = await req.json().catch(() => null);
  const filename = cleanName(body?.filename);
  if (!filename) return NextResponse.json({ error: "A file name is required (no / or \\, up to 255 characters)." }, { status: 400 });
  let totalBytes: bigint;
  try {
    totalBytes = BigInt(body?.totalBytes);
    if (totalBytes < BigInt(0)) throw new Error();
  } catch {
    return NextResponse.json({ error: "totalBytes must be a non-negative integer." }, { status: 400 });
  }
  const expectedHash = normalizeExpectedHash(body?.expectedHash);
  if (expectedHash === "invalid") return NextResponse.json({ error: "The expected hash must be an MD5, SHA-1 or SHA-256 in hex." }, { status: 400 });
  const folderId = typeof body?.folderId === "string" && body.folderId ? body.folderId : null;
  const folder = await folderFor(kase.id, folderId);
  if (folder instanceof NextResponse) return folder;
  const folders = relativeFolders(body?.relativePath, filename);
  if (folders === null) return NextResponse.json({ error: "relativePath must be a folder path ending with the file name, without '.' or '..' parts." }, { status: 400 });

  await sweepExpiredEvidenceUploads();
  const scope = scopeOf(kase.organizationId);

  // Serialized per organization so two uploads can't both pass the quota and space checks
  // for the same remaining room.
  return withSessionLock(`evidence-quota:${scope}`, async () => {
    const overQuota = await quotaProblem(scope, totalBytes);
    if (overQuota) return NextResponse.json({ error: overQuota, code: "quota_exceeded" }, { status: 413 });
    const chosen = await chooseSource(scope, totalBytes);
    if (!chosen.source) return NextResponse.json({ error: chosen.reason, code: "insufficient_storage" }, { status: 507 });
    const source = chosen.source;

    const upload = await prisma.evidenceUpload.create({
      data: {
        caseId: kase.id, organizationId: kase.organizationId, folderId,
        filename, relativePath: folders.length ? [...folders, filename].join("/") : null,
        totalBytes, sourceId: source.id, stagingRelPath: "pending", expectedHash,
        uploadedById: who.actor.id, expiresAt: new Date(Date.now() + UPLOAD_TTL_MS),
      },
    });
    const stagingRelPath = path.join("staging", `${upload.id}.partial`);
    try {
      const abs = absolutePath(source, stagingRelPath);
      await fs.promises.mkdir(path.dirname(abs), { recursive: true });
      await fs.promises.writeFile(abs, Buffer.alloc(0), { flag: "wx", mode: 0o600 });
    } catch (e) {
      await prisma.evidenceUpload.delete({ where: { id: upload.id } });
      return NextResponse.json({ error: `Could not write to storage source "${source.name}": ${(e as Error).message}` }, { status: 507 });
    }
    await prisma.evidenceUpload.update({ where: { id: upload.id }, data: { stagingRelPath } });
    startHashers(upload.id);

    return NextResponse.json({ uploadId: upload.id, chunkSize: await getRamChunkSize(), source: source.name }, { status: 201 });
  });
}
