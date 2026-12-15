/** GET /api/evidence/items/[itemId]/image/list?volume=p1&path=/Users&offset=0&limit=500&filter=
 *  One page of a folder inside a disk image. Allowed on closed cases (browsing). */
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
  const sp = req.nextUrl.searchParams;
  const volume = volumeParam(sp.get("volume"));
  const path = imagePathParam(sp.get("path"));
  if (!volume || !path) return NextResponse.json({ error: "Invalid volume or path." }, { status: 400 });
  try {
    const image = await imageRequestFor(l.item);
    const r = await runImageRead({
      cmd: "list", image, volume, path,
      offset: Math.max(0, Number(sp.get("offset") ?? 0) || 0), limit: Math.min(2000, Math.max(1, Number(sp.get("limit") ?? 500) || 500)),
      filter: (sp.get("filter") ?? "").slice(0, 200),
    }, { timeoutMs: 60_000 });
    return NextResponse.json(jsonSafe({ volume, path, ...r }));
  } catch (e) {
    return imageErrorResponse(e);
  }
}
