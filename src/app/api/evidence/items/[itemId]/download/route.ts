/**
 * GET /api/evidence/items/[itemId]/download — the item's bytes as an attachment, with
 * single-range support (Range: bytes=a-b) so large images can be fetched in parts and
 * resumed. Every full download (and the first part of a ranged one) is in the custody log.
 * Allowed on closed cases: reading evidence changes nothing.
 */
import { NextRequest, NextResponse } from "next/server";
import fs from "fs";
import { Readable } from "stream";
import { evidenceActor, itemFor } from "@/lib/evidence/access";
import { absolutePath, logCustody } from "@/lib/evidence/store";
import { prisma } from "@/lib/db/prisma";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ itemId: string }> };

function contentDisposition(name: string): string {
  const ascii = name.replace(/[^\x20-\x7e]|["\\]/g, "_");
  return `attachment; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(name)}`;
}

export async function GET(req: NextRequest, props: Params) {
  const { itemId } = await props.params;
  const who = await evidenceActor(req);
  if (who instanceof NextResponse) return who;
  const loaded = await itemFor(who.actor, itemId);
  if (loaded instanceof NextResponse) return loaded;
  const { item, kase } = loaded;
  if (!item.blob) return NextResponse.json({ error: "This item has no stored bytes." }, { status: 404 });

  const file = absolutePath(item.blob.source, item.blob.relPath);
  const size = item.sizeBytes;
  let start = BigInt(0);
  let end = size - BigInt(1);
  let partial = false;
  const range = req.headers.get("range");
  if (range) {
    const m = /^bytes=(\d*)-(\d*)$/.exec(range.trim());
    if (!m || (!m[1] && !m[2])) return new NextResponse(null, { status: 416, headers: { "Content-Range": `bytes */${size}` } });
    if (m[1]) { start = BigInt(m[1]); if (m[2]) end = BigInt(m[2]) < end ? BigInt(m[2]) : end; }
    else { const n = BigInt(m[2]); start = n >= size ? BigInt(0) : size - n; }
    if (start > end || start >= size) return new NextResponse(null, { status: 416, headers: { "Content-Range": `bytes */${size}` } });
    partial = true;
  }

  try { await fs.promises.access(file, fs.constants.R_OK); } catch {
    return NextResponse.json({ error: "The stored file is not readable: its storage source may be unmounted." }, { status: 503 });
  }

  if (!partial || start === BigInt(0)) {
    await logCustody(prisma, { itemId: item.id, caseId: kase.id, action: "downloaded", actor: who.custody, details: partial ? { range } : {} });
  }

  const length = size === BigInt(0) ? 0 : Number(end - start + BigInt(1));
  const body = size === BigInt(0)
    ? null
    : (Readable.toWeb(fs.createReadStream(file, { start: Number(start), end: Number(end) })) as unknown as ReadableStream);
  return new NextResponse(body, {
    status: partial ? 206 : 200,
    headers: {
      "Content-Type": "application/octet-stream",
      "Content-Length": String(length),
      "Content-Disposition": contentDisposition(item.name),
      "Accept-Ranges": "bytes",
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": "default-src 'none'; sandbox",
      "Cache-Control": "no-store",
      ...(partial ? { "Content-Range": `bytes ${start}-${end}/${size}` } : {}),
    },
  });
}
