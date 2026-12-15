/** GET /api/evidence/items/[itemId]/image/entry?volume=p1&path=/Users/alice/NTUSER.DAT
 *  Full metadata of one file or folder inside a disk image (NTFS record and $FILE_NAME
 *  times and streams, inode and mode, …). */
import { NextRequest, NextResponse } from "next/server";
import { jsonSafe } from "@/lib/evidence/access";
import { imageRequestFor, runImageRead } from "@/lib/evidence/image";
import { imageErrorResponse, imagePathParam, loadImageItem, volumeParam } from "@/lib/evidence/image-route";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ itemId: string }> };

export async function GET(req: NextRequest, props: Params) {
  const { itemId } = await props.params;
  const l = await loadImageItem(req, itemId);
  if (l instanceof NextResponse) return l;
  const volume = volumeParam(req.nextUrl.searchParams.get("volume"));
  const path = imagePathParam(req.nextUrl.searchParams.get("path"));
  const mftRaw = req.nextUrl.searchParams.get("mft");
  const mft = mftRaw && /^\d{1,12}$/.test(mftRaw) ? Number(mftRaw) : null;
  if (!volume || !path) return NextResponse.json({ error: "Invalid volume or path." }, { status: 400 });
  try {
    const r = await runImageRead({ cmd: "stat", image: await imageRequestFor(l.item), volume, path, ...(mft !== null ? { mft } : {}) }, { timeoutMs: 60_000 });
    return NextResponse.json(jsonSafe({ volume, path, ...r }));
  } catch (e) {
    return imageErrorResponse(e);
  }
}
