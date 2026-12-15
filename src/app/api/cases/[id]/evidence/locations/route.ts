/** GET /api/cases/[id]/evidence/locations — the evidence locations this case's organization may use. */
import { NextRequest, NextResponse } from "next/server";
import { evidenceActor, caseFor, jsonSafe } from "@/lib/evidence/access";
import { locationsForCase } from "@/lib/evidence/locations";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ id: string }> };

export async function GET(req: NextRequest, props: Params) {
  const { id } = await props.params;
  const who = await evidenceActor(req);
  if (who instanceof NextResponse) return who;
  const kase = await caseFor(who.actor, id);
  if (kase instanceof NextResponse) return kase;
  const locs = await locationsForCase(kase.organizationId);
  return NextResponse.json(jsonSafe({ locations: locs.map((l) => ({ id: l.id, name: l.name, note: l.note })) }));
}
