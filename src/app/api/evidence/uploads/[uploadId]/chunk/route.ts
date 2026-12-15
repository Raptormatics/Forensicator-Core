/**
 * PUT /api/evidence/uploads/[uploadId]/chunk?offset=<bytes>
 * One raw-binary chunk. Same protocol as the RAM chunked upload: chunks arrive in order;
 * a wrong offset gets 409 with the expected one, so a client can resume after any failure.
 */
import { NextRequest, NextResponse } from "next/server";
import fs from "fs";
import { prisma } from "@/lib/db/prisma";
import { loadUpload, inactive } from "@/lib/evidence/upload-route";
import { absolutePath } from "@/lib/evidence/store";
import { hashersFor } from "@/lib/evidence/upload-hash";
import { getRamChunkSize } from "@/lib/settings/system";
import { withSessionLock } from "@/lib/shared/chunked-upload-state";
import { guardCaseOpen } from "@/lib/cases/case-lock";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const OVERHEAD_ALLOWANCE_BYTES = 4096;

type Params = { params: Promise<{ uploadId: string }> };

export async function PUT(req: NextRequest, props: Params) {
  const { uploadId } = await props.params;
  const loaded = await loadUpload(req, uploadId);
  if (loaded instanceof NextResponse) return loaded;
  const stopped = inactive(loaded.upload);
  if (stopped) return stopped;
  const closed = await guardCaseOpen({ caseId: loaded.kase.id }, "adding evidence");
  if (closed) return closed;

  let offset: bigint;
  try {
    offset = BigInt(req.nextUrl.searchParams.get("offset") ?? "x");
    if (offset < BigInt(0)) throw new Error();
  } catch {
    return NextResponse.json({ error: "offset must be a non-negative integer." }, { status: 400 });
  }
  const chunkSize = await getRamChunkSize();
  const contentLength = Number(req.headers.get("content-length"));
  if (!Number.isFinite(contentLength) || contentLength <= 0) return NextResponse.json({ error: "Content-Length is required." }, { status: 411 });
  if (contentLength > chunkSize + OVERHEAD_ALLOWANCE_BYTES) return NextResponse.json({ error: `Each chunk must be at most ${chunkSize} bytes.` }, { status: 413 });

  const buffer = Buffer.from(await req.arrayBuffer());

  const result = await withSessionLock(uploadId, async () => {
    const u = await prisma.evidenceUpload.findUnique({ where: { id: uploadId }, include: { source: true } });
    if (!u || u.status !== "uploading") return { status: 409, body: { error: `This upload is already ${u?.status ?? "gone"}.` } };
    if (offset !== u.receivedBytes) return { status: 409, body: { error: "offset_mismatch", expectedOffset: u.receivedBytes.toString() } };
    if (u.receivedBytes + BigInt(buffer.length) > u.totalBytes) return { status: 400, body: { error: "This chunk goes past the declared file size." } };

    const partial = absolutePath(u.source, u.stagingRelPath);
    const h = await hashersFor(u.id, partial, u.receivedBytes);
    const fh = await fs.promises.open(partial, "r+");
    try {
      await fh.write(buffer, 0, buffer.length, Number(offset));
    } finally {
      await fh.close();
    }
    h.update(buffer);
    const updated = await prisma.evidenceUpload.update({
      where: { id: u.id },
      data: { receivedBytes: u.receivedBytes + BigInt(buffer.length) },
      select: { receivedBytes: true, totalBytes: true },
    });
    return { status: 200, body: { receivedBytes: updated.receivedBytes.toString(), totalBytes: updated.totalBytes.toString() } };
  });
  return NextResponse.json(result.body, { status: result.status });
}
