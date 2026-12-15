/**
 * Turns a fully written, hashed staging file into a stored evidence item: the blob (an
 * identical file the organization already stored on that source is reused and the staging
 * file dropped), the item, and its custody log. Used by browser uploads, copies from an
 * evidence location, and files collected from disk images.
 */
import fs from "fs";
import path from "path";
import { Prisma, type EvidenceStorageSource, type EvidenceItem } from "@prisma/client";
import { prisma } from "@/lib/db/prisma";
import { withSessionLock } from "@/lib/shared/chunked-upload-state";
import { absolutePath, blobRelPath, detectKind, logCustody, scopeOf, type CustodyActor } from "./store";

/** Finds or creates each folder of `names` under `parentId`. Serialized per case. */
export async function ensureFolders(caseId: string, parentId: string | null, names: string[], userId: string): Promise<string | null> {
  if (names.length === 0) return parentId;
  return withSessionLock(`evidence-folders:${caseId}`, async () => {
    let current = parentId;
    for (const raw of names) {
      const name = raw.replace(/[\/\\\x00-\x1f]/g, "_").slice(0, 255) || "_";
      const found = await prisma.evidenceFolder.findFirst({ where: { caseId, parentId: current, name }, select: { id: true } });
      current = found ? found.id : (await prisma.evidenceFolder.create({ data: { caseId, parentId: current, name, createdById: userId } })).id;
    }
    return current;
  });
}

/** "image.E01" → "image (2).E01" while the name is taken in the folder. */
export async function freeName(caseId: string, folderId: string | null, name: string): Promise<string> {
  const ext = path.extname(name);
  const stem = ext ? name.slice(0, -ext.length) : name;
  let candidate = name;
  for (let n = 2; await prisma.evidenceItem.findFirst({ where: { caseId, folderId, name: candidate }, select: { id: true } }); n++) {
    candidate = `${stem} (${n})${ext}`;
  }
  return candidate;
}

export async function readHead(file: string): Promise<Buffer | null> {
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

export type FinalizeInput = {
  source: EvidenceStorageSource;
  staging: string; // absolute path, on `source`
  sizeBytes: bigint;
  hashes: { sha256: string; sha1: string; md5: string };
  caseId: string;
  organizationId: string | null;
  folderId: string | null;
  filename: string;
  expectedHash?: string | null;
  originalPath?: string | null;
  addedById: string;
  uploadTokenId?: string | null;
  actor: CustodyActor;
  /** Goes into the "added" custody event (via, where from). */
  addedDetails: Record<string, unknown>;
  derivedFromId?: string | null;
  derivedFrom?: Record<string, unknown> | null;
  /** Runs inside the item's transaction (e.g. marking the upload complete). */
  inTransaction?: (tx: Prisma.TransactionClient, item: EvidenceItem) => Promise<void>;
};

export async function finalizeStoredItem(f: FinalizeInput): Promise<EvidenceItem> {
  const { sha256, sha1, md5 } = f.hashes;
  const scope = scopeOf(f.organizationId);
  const kind = detectKind(f.filename, await readHead(f.staging));

  // Same lock as item deletion, so the last item using these bytes can't be deleted (and
  // the file removed) between finding the blob here and the new item pointing at it.
  return withSessionLock(`evidence-blob:${scope}:${sha256}`, async () => {
    let blob = await prisma.evidenceBlob.findUnique({ where: { sourceId_scope_sha256: { sourceId: f.source.id, scope, sha256 } } });
    let reused = !!blob;
    if (!blob) {
      const relPath = blobRelPath(scope, sha256);
      const target = absolutePath(f.source, relPath);
      await fs.promises.mkdir(path.dirname(target), { recursive: true });
      await fs.promises.rename(f.staging, target);
      await fs.promises.chmod(target, 0o440).catch(() => {});
      try {
        blob = await prisma.evidenceBlob.create({ data: { sourceId: f.source.id, scope, sha256, sizeBytes: f.sizeBytes, relPath } });
      } catch (e) {
        // Another file with the same bytes won the race; it owns the blob now.
        if (!(e instanceof Prisma.PrismaClientKnownRequestError && e.code === "P2002")) throw e;
        blob = await prisma.evidenceBlob.findUniqueOrThrow({ where: { sourceId_scope_sha256: { sourceId: f.source.id, scope, sha256 } } });
        reused = true;
      }
    } else {
      await fs.promises.unlink(f.staging).catch(() => {});
    }

    const name = await freeName(f.caseId, f.folderId, f.filename);
    const expected = f.expectedHash ?? null;
    const hashStatus = !expected ? "hashed" : [sha256, sha1, md5].includes(expected) ? "verified" : "mismatch";

    return prisma.$transaction(async (tx) => {
      const created = await tx.evidenceItem.create({
        data: {
          caseId: f.caseId, organizationId: f.organizationId, folderId: f.folderId, name, kind, storage: "stored",
          blobId: blob!.id, sizeBytes: f.sizeBytes, sha256, sha1, md5, expectedHash: expected, hashStatus,
          originalPath: f.originalPath ?? null, addedById: f.addedById, uploadTokenId: f.uploadTokenId ?? null,
          derivedFromId: f.derivedFromId ?? null,
          derivedFrom: (f.derivedFrom ?? undefined) as Prisma.InputJsonValue | undefined,
        },
      });
      await logCustody(tx, {
        itemId: created.id, caseId: f.caseId, action: "added", actor: f.actor,
        details: { ...f.addedDetails, sizeBytes: f.sizeBytes.toString(), storageSource: f.source.name, deduplicated: reused },
      });
      await logCustody(tx, { itemId: created.id, caseId: f.caseId, action: "hashed", actor: f.actor, details: { sha256, sha1, md5 } });
      if (expected) {
        await logCustody(tx, {
          itemId: created.id, caseId: f.caseId, action: hashStatus === "verified" ? "verified" : "hash_mismatch", actor: f.actor,
          details: { expectedHash: expected },
        });
      }
      if (f.inTransaction) await f.inTransaction(tx, created);
      return created;
    });
  });
}
