/** GET /api/evidence/items/[itemId]/image/deleted?volume=p2&offset=0&scan=20000
 *  Deleted files and folders on an NTFS volume: unused MFT records that still have a name,
 *  scanned [offset, offset + scan) at a time (next = where the following scan starts).
 *  Their data may since have been overwritten. Allowed on closed cases (browsing). */
import { NextRequest, NextResponse } from "next/server";
import { jsonSafe } from "@/lib/evidence/access";
import { imageRequestFor, runImageRead } from "@/lib/evidence/image";
import { imageErrorResponse, loadImageItem, volumeParam } from "@/lib/evidence/image-route";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ itemId: string }> };

export async function GET(req: NextRequest, props: Params) {
  const { itemId } = await props.params;
  const l = await loadImageItem(req, itemId);
  if (l instanceof NextResponse) return l;
  const sp = req.nextUrl.searchParams;
  const volume = volumeParam(sp.get("volume"));
  if (!volume) return NextResponse.json({ error: "Invalid volume." }, { status: 400 });
  try {
    const r = await runImageRead({
      cmd: "deleted", image: await imageRequestFor(l.item), volume,
      offset: Math.max(0, Number(sp.get("offset") ?? 0) || 0), scan: Math.min(200000, Math.max(1000, Number(sp.get("scan") ?? 20000) || 20000)),
    }, { timeoutMs: 180_000 });
    return NextResponse.json(jsonSafe({ volume, ...r }));
  } catch (e) {
    return imageErrorResponse(e);
  }
}
