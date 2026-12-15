/**
 * POST /api/evidence/uploads/[uploadId]/complete
 * Finishes an upload once every byte is in: final hashes, the expected-hash check, the blob
 * (an identical file the organization already stored on that source is reused, and the
 * partial dropped), the folders of an uploaded folder path, the item and its custody log.
 */
import { NextRequest, NextResponse } from "next/server";
import fs from "fs";
import path from "path";
import { Prisma } from "@prisma/client";
import { prisma } from "@/lib/db/prisma";
import { loadUpload, inactive } from "@/lib/evidence/upload-route";
import { absolutePath, blobRelPath, detectKind, logCustody, scopeOf } from "@/lib/evidence/store";
import { hashersFor, dropHashers } from "@/lib/evidence/upload-hash";
import { withSessionLock, deleteSessionState } from "@/lib/shared/chunked-upload-state";
import { guardCaseOpen } from "@/lib/cases/case-lock";
import { jsonSafe } from "@/lib/evidence/access";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ uploadId: string }> };

async function readHead(file: string): Promise<Buffer | null> {
  const fh = await fs.promises.open(file, "r").catch(() => null);
  if (!fh) return null;
  try {
    const buf = Buffer.alloc(16);
    const { bytesRead } = await fh.read(buf, 0, 16, 0);
    return buf.subarray(0, bytesRead);
  } finally {
    await fh.close();
  }
}

/** Finds or creates each folder of `names` under `parentId`. Serialized per case. */
async function ensureFolders(caseId: string, parentId: string | null, names: string[], userId: string): Promise<string | null> {
  return withSessionLock(`evidence-folders:${caseId}`, async () => {
    let current = parentId;
    for (const name of names) {
      const found = await prisma.evidenceFolder.findFirst({ where: { caseId, parentId: current, name }, select: { id: true } });
      current = found ? found.id : (await prisma.evidenceFolder.create({ data: { caseId, parentId: current, name, createdById: userId } })).id;
    }
    return current;
  });
}

/** "image.E01" → "image (2).E01" while the name is taken in the folder. */
async function freeName(caseId: string, folderId: string | null, name: string): Promise<string> {
  const ext = path.extname(name);
  const stem = ext ? name.slice(0, -ext.length) : name;
  let candidate = name;
  for (let n = 2; await prisma.evidenceItem.findFirst({ where: { caseId, folderId, name: candidate }, select: { id: true } }); n++) {
    candidate = `${stem} (${n})${ext}`;
  }
  return candidate;
}

export async function POST(req: NextRequest, props: Params) {
  const { uploadId } = await props.params;
  const loaded = await loadUpload(req, uploadId);
  if (loaded instanceof NextResponse) return loaded;
  const stopped = inactive(loaded.upload);
  if (stopped) return stopped;
  const closed = await guardCaseOpen({ caseId: loaded.kase.id }, "adding evidence");
  if (closed) return closed;
  const { who } = loaded;

  return withSessionLock(uploadId, async () => {
    const u = await prisma.evidenceUpload.findUnique({ where: { id: uploadId }, include: { source: true } });
    if (!u || u.status !== "uploading") return NextResponse.json({ error: `This upload is already ${u?.status ?? "gone"}.` }, { status: 409 });
    if (u.receivedBytes !== u.totalBytes) {
      return NextResponse.json({ error: `Only ${u.receivedBytes} of ${u.totalBytes} bytes have arrived.`, receivedBytes: u.receivedBytes.toString() }, { status: 409 });
    }

    const partial = absolutePath(u.source, u.stagingRelPath);
    const h = await hashersFor(u.id, partial, u.receivedBytes);
    // copy(): a failed completion can be retried with the same running hashes.
    const sha256 = h.sha256.copy().digest("hex");
    const sha1 = h.sha1.copy().digest("hex");
    const md5 = h.md5.copy().digest("hex");
    const kind = detectKind(u.filename, await readHead(partial));
    const scope = scopeOf(u.organizationId);

    const relFolders = u.relativePath ? u.relativePath.split("/").slice(0, -1) : [];
    const folderId = relFolders.length ? await ensureFolders(u.caseId, u.folderId, relFolders, who.actor.id) : u.folderId;

    // Same lock as item deletion, so the last item using these bytes can't be deleted (and
    // the file removed) between finding the blob here and the new item pointing at it.
    const item = await withSessionLock(`evidence-blob:${scope}:${sha256}`, async () => {
    // The blob: reuse an identical one, else move the partial into place (same file system).
    let blob = await prisma.evidenceBlob.findUnique({ where: { sourceId_scope_sha256: { sourceId: u.sourceId, scope, sha256 } } });
    let reused = !!blob;
    if (!blob) {
      const relPath = blobRelPath(scope, sha256);
      const target = absolutePath(u.source, relPath);
      await fs.promises.mkdir(path.dirname(target), { recursive: true });
      await fs.promises.rename(partial, target);
      await fs.promises.chmod(target, 0o440).catch(() => {});
      try {
        blob = await prisma.evidenceBlob.create({ data: { sourceId: u.sourceId, scope, sha256, sizeBytes: u.totalBytes, relPath } });
      } catch (e) {
        // Another upload of the same bytes won the race; it owns the file now.
        if (!(e instanceof Prisma.PrismaClientKnownRequestError && e.code === "P2002")) throw e;
        blob = await prisma.evidenceBlob.findUniqueOrThrow({ where: { sourceId_scope_sha256: { sourceId: u.sourceId, scope, sha256 } } });
        reused = true;
      }
    } else {
      await fs.promises.unlink(partial).catch(() => {});
    }

    const name = await freeName(u.caseId, folderId, u.filename);
    const expected = u.expectedHash;
    const hashStatus = !expected ? "hashed" : [sha256, sha1, md5].includes(expected) ? "verified" : "mismatch";

    return prisma.$transaction(async (tx) => {
      const created = await tx.evidenceItem.create({
        data: {
          caseId: u.caseId, organizationId: u.organizationId, folderId, name, kind, storage: "stored",
          blobId: blob!.id, sizeBytes: u.totalBytes, sha256, sha1, md5, expectedHash: expected, hashStatus,
          originalPath: u.relativePath, addedById: who.actor.id, uploadTokenId: u.uploadTokenId,
        },
      });
      await logCustody(tx, {
        itemId: created.id, caseId: u.caseId, action: "added", actor: who.custody,
        details: { via: "browser upload", filename: u.filename, originalPath: u.relativePath, sizeBytes: u.totalBytes.toString(), storageSource: u.source.name, deduplicated: reused },
      });
      await logCustody(tx, { itemId: created.id, caseId: u.caseId, action: "hashed", actor: who.custody, details: { sha256, sha1, md5 } });
      if (expected) {
        await logCustody(tx, {
          itemId: created.id, caseId: u.caseId, action: hashStatus === "verified" ? "verified" : "hash_mismatch", actor: who.custody,
          details: { expectedHash: expected },
        });
      }
      await tx.evidenceUpload.update({ where: { id: u.id }, data: { status: "complete", itemId: created.id } });
      return created;
    });
    });

    dropHashers(u.id);
    deleteSessionState(u.id);
    return NextResponse.json(jsonSafe({ item }), { status: 201 });
  });
}
