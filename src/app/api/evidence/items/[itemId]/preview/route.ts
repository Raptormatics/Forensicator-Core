/**
 * GET /api/evidence/items/[itemId]/preview?offset=<n> — up to 64 KB of the item's bytes as
 * base64, for the hex/text viewer. Never interpreted or rendered by the server. Allowed on
 * closed cases. Only the first preview of an item per user and day goes in the custody log,
 * so paging through a file doesn't flood it.
 */
import { NextRequest, NextResponse } from "next/server";
import fs from "fs";
import { evidenceActor, itemFor } from "@/lib/evidence/access";
import { absolutePath, logCustody } from "@/lib/evidence/store";
import { prisma } from "@/lib/db/prisma";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const PREVIEW_BYTES = 64 * 1024;

type Params = { params: Promise<{ itemId: string }> };

export async function GET(req: NextRequest, props: Params) {
  const { itemId } = await props.params;
  const who = await evidenceActor(req);
  if (who instanceof NextResponse) return who;
  const loaded = await itemFor(who.actor, itemId);
  if (loaded instanceof NextResponse) return loaded;
  const { item, kase } = loaded;
  if (!item.blob) return NextResponse.json({ error: "This item has no stored bytes." }, { status: 404 });

  let offset = Number(req.nextUrl.searchParams.get("offset") ?? 0);
  if (!Number.isSafeInteger(offset) || offset < 0) offset = 0;
  const size = Number(item.sizeBytes);
  if (offset > size) offset = Math.max(0, size - PREVIEW_BYTES);

  const fh = await fs.promises.open(absolutePath(item.blob.source, item.blob.relPath), "r").catch(() => null);
  if (!fh) return NextResponse.json({ error: "The stored file is not readable: its storage source may be unmounted." }, { status: 503 });
  let data: Buffer;
  try {
    const buf = Buffer.alloc(Math.min(PREVIEW_BYTES, Math.max(0, size - offset)));
    const { bytesRead } = await fh.read(buf, 0, buf.length, offset);
    data = buf.subarray(0, bytesRead);
  } finally {
    await fh.close();
  }

  const since = new Date(Date.now() - 24 * 60 * 60 * 1000);
  const recent = await prisma.evidenceCustodyEvent.findFirst({ where: { itemId: item.id, action: "previewed", actorId: who.actor.id, at: { gt: since } }, select: { id: true } });
  if (!recent) await logCustody(prisma, { itemId: item.id, caseId: kase.id, action: "previewed", actor: who.custody });

  return NextResponse.json(
    { offset, length: data.length, size: item.sizeBytes.toString(), data: data.toString("base64") },
    { headers: { "Cache-Control": "no-store" } },
  );
}
