/** GET /api/evidence/items/[itemId]/image/preview?volume=p1&path=/x&stream=&offset=0
 *  Up to 64 KB of a file (or NTFS alternate data stream) inside a disk image, as base64 for
 *  the hex/text viewer. Never interpreted by the server. The image's custody log records the
 *  first preview of each path per user and day. */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { imageRequestFor, runImageRead } from "@/lib/evidence/image";
import { imageErrorResponse, imagePathParam, loadImageItem, volumeParam } from "@/lib/evidence/image-route";
import { logCustody } from "@/lib/evidence/store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ itemId: string }> };

export async function GET(req: NextRequest, props: Params) {
  const { itemId } = await props.params;
  const l = await loadImageItem(req, itemId);
  if (l instanceof NextResponse) return l;
  const sp = req.nextUrl.searchParams;
  const volume = volumeParam(sp.get("volume"));
  const path = imagePathParam(sp.get("path"));
  const stream = (sp.get("stream") || "").slice(0, 255) || null;
  const mft = /^\d{1,12}$/.test(sp.get("mft") ?? "") ? Number(sp.get("mft")) : null; // a deleted file, by MFT record
  if (!volume || !path) return NextResponse.json({ error: "Invalid volume or path." }, { status: 400 });
  try {
    const r = await runImageRead({
      cmd: "read", image: await imageRequestFor(l.item), volume, path, stream, ...(mft !== null ? { mft } : {}),
      offset: Math.max(0, Number(sp.get("offset") ?? 0) || 0), length: 65536,
    }, { timeoutMs: 60_000 });
    const since = new Date(Date.now() - 24 * 60 * 60 * 1000);
    const where = { itemId: l.item.id, action: "previewed_in_image", actorId: l.who.actor.id, at: { gt: since }, details: { path: ["path"], equals: `${volume}:${mft !== null ? `mft ${mft}` : path}${stream ? `:${stream}` : ""}` } };
    if (!(await prisma.evidenceCustodyEvent.findFirst({ where, select: { id: true } }))) {
      await logCustody(prisma, { itemId: l.item.id, caseId: l.kase.id, action: "previewed_in_image", actor: l.who.custody, details: { path: `${volume}:${mft !== null ? `mft ${mft}` : path}${stream ? `:${stream}` : ""}` } });
    }
    return NextResponse.json(r, { headers: { "Cache-Control": "no-store" } });
  } catch (e) {
    return imageErrorResponse(e);
  }
}
