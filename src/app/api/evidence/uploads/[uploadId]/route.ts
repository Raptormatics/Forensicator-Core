/**
 * GET    /api/evidence/uploads/[uploadId] — progress, to resume from receivedBytes.
 * DELETE /api/evidence/uploads/[uploadId] — cancel and remove the partial file.
 */
import { NextRequest, NextResponse } from "next/server";
import fs from "fs";
import { prisma } from "@/lib/db/prisma";
import { loadUpload } from "@/lib/evidence/upload-route";
import { absolutePath } from "@/lib/evidence/store";
import { dropHashers } from "@/lib/evidence/upload-hash";
import { withSessionLock, deleteSessionState } from "@/lib/shared/chunked-upload-state";
import { jsonSafe } from "@/lib/evidence/access";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ uploadId: string }> };

export async function GET(req: NextRequest, props: Params) {
  const { uploadId } = await props.params;
  const loaded = await loadUpload(req, uploadId);
  if (loaded instanceof NextResponse) return loaded;
  const u = loaded.upload;
  return NextResponse.json(jsonSafe({
    id: u.id, filename: u.filename, relativePath: u.relativePath, folderId: u.folderId, caseId: u.caseId,
    totalBytes: u.totalBytes, receivedBytes: u.receivedBytes, status: u.status, itemId: u.itemId, expiresAt: u.expiresAt,
  }));
}

export async function DELETE(req: NextRequest, props: Params) {
  const { uploadId } = await props.params;
  const loaded = await loadUpload(req, uploadId);
  if (loaded instanceof NextResponse) return loaded;
  return withSessionLock(uploadId, async () => {
    const u = await prisma.evidenceUpload.findUnique({ where: { id: uploadId }, include: { source: true } });
    if (!u || u.status !== "uploading") return NextResponse.json({ error: `This upload is already ${u?.status ?? "gone"}.` }, { status: 409 });
    try { await fs.promises.unlink(absolutePath(u.source, u.stagingRelPath)); } catch { /* already gone */ }
    await prisma.evidenceUpload.update({ where: { id: u.id }, data: { status: "cancelled" } });
    dropHashers(u.id);
    deleteSessionState(u.id);
    return NextResponse.json({ ok: true });
  });
}
