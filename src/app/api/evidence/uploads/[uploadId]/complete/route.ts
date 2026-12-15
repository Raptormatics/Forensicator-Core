/**
 * POST /api/evidence/uploads/[uploadId]/complete
 * Finishes an upload once every byte is in: final hashes, the expected-hash check, the blob
 * (an identical file the organization already stored on that source is reused, and the
 * partial dropped), the folders of an uploaded folder path, the item and its custody log.
 */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { loadUpload, inactive } from "@/lib/evidence/upload-route";
import { absolutePath } from "@/lib/evidence/store";
import { hashersFor, dropHashers } from "@/lib/evidence/upload-hash";
import { withSessionLock, deleteSessionState } from "@/lib/shared/chunked-upload-state";
import { guardCaseOpen } from "@/lib/cases/case-lock";
import { jsonSafe } from "@/lib/evidence/access";
import { ensureFolders, finalizeStoredItem } from "@/lib/evidence/finalize";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ uploadId: string }> };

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
    const hashes = { sha256: h.sha256.copy().digest("hex"), sha1: h.sha1.copy().digest("hex"), md5: h.md5.copy().digest("hex") };

    const relFolders = u.relativePath ? u.relativePath.split("/").slice(0, -1) : [];
    const folderId = await ensureFolders(u.caseId, u.folderId, relFolders, who.actor.id);

    const item = await finalizeStoredItem({
      source: u.source, staging: partial, sizeBytes: u.totalBytes, hashes,
      caseId: u.caseId, organizationId: u.organizationId, folderId, filename: u.filename,
      expectedHash: u.expectedHash, originalPath: u.relativePath, addedById: who.actor.id, uploadTokenId: u.uploadTokenId,
      actor: who.custody,
      addedDetails: { via: "browser upload", filename: u.filename, originalPath: u.relativePath },
      inTransaction: async (tx, created) => {
        await tx.evidenceUpload.update({ where: { id: u.id }, data: { status: "complete", itemId: created.id } });
      },
    });

    dropHashers(u.id);
    deleteSessionState(u.id);
    return NextResponse.json(jsonSafe({ item }), { status: 201 });
  });
}
