/** GET /api/cases/[id]/evidence/locations/[locationId]?path=a/b&offset=0 — one page of a folder
 *  on an evidence location, for picking files to link or copy into the case. */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { evidenceActor, caseFor, jsonSafe } from "@/lib/evidence/access";
import { browseLocation, locationAllowed, LocationError } from "@/lib/evidence/locations";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ id: string; locationId: string }> };

export async function GET(req: NextRequest, props: Params) {
  const { id, locationId } = await props.params;
  const who = await evidenceActor(req);
  if (who instanceof NextResponse) return who;
  const kase = await caseFor(who.actor, id);
  if (kase instanceof NextResponse) return kase;
  const loc = await prisma.evidenceLocation.findUnique({ where: { id: locationId } }).catch(() => null);
  if (!loc || !locationAllowed(loc, kase.organizationId)) return NextResponse.json({ error: "Evidence location not found" }, { status: 404 });
  const sp = req.nextUrl.searchParams;
  try {
    const page = await browseLocation(loc, sp.get("path") ?? "", Number(sp.get("offset") ?? 0) || 0, Number(sp.get("limit") ?? 500) || 500);
    return NextResponse.json(jsonSafe({ location: { id: loc.id, name: loc.name }, ...page }));
  } catch (e) {
    if (e instanceof LocationError) return NextResponse.json({ error: e.message }, { status: e.status });
    throw e;
  }
}
