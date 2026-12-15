/**
 * PATCH  /api/settings/evidence-locations/[locationId] { name?, organizationIds?, note?, enabled? }
 * DELETE /api/settings/evidence-locations/[locationId] — only when no item is linked from it
 *        (disable it instead to stop new links while keeping the linked items readable).
 * The directory can't change: linked items are addressed relative to it.
 */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { actorOr401, instanceAdminRequired } from "@/lib/auth/org-access";
import { isInstanceAdminActor } from "@/lib/auth/api-guard";
import { jsonSafe } from "@/lib/evidence/access";
import { parseLocationInput } from "@/lib/evidence/location-input";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ locationId: string }> };

async function load(req: NextRequest, props: Params) {
  const actor = await actorOr401(req);
  if (actor instanceof NextResponse) return actor;
  if (!isInstanceAdminActor(actor)) return instanceAdminRequired();
  const { locationId } = await props.params;
  const loc = await prisma.evidenceLocation.findUnique({ where: { id: locationId } }).catch(() => null);
  if (!loc) return NextResponse.json({ error: "Evidence location not found" }, { status: 404 });
  return { actor, loc };
}

export async function PATCH(req: NextRequest, props: Params) {
  const l = await load(req, props);
  if (l instanceof NextResponse) return l;
  const body = await req.json().catch(() => ({}));
  if (body?.path !== undefined && body.path !== l.loc.rootPath) {
    return NextResponse.json({ error: "A location's directory can't be changed; add a new location instead." }, { status: 400 });
  }
  const input = await parseLocationInput(body, false);
  if ("error" in input) return NextResponse.json({ error: input.error }, { status: 400 });
  const updated = await prisma.evidenceLocation.update({ where: { id: l.loc.id }, data: input });
  await prisma.auditLog.create({
    data: { actorId: l.actor.id, actorEmail: l.actor.email, action: "update", resourceType: "evidence_location", resourceId: l.loc.id, severity: "info", metadata: jsonSafe(input) as object },
  }).catch(() => {});
  return NextResponse.json(jsonSafe({ location: updated }));
}

export async function DELETE(req: NextRequest, props: Params) {
  const l = await load(req, props);
  if (l instanceof NextResponse) return l;
  const linked = await prisma.evidenceItem.count({ where: { locationId: l.loc.id } });
  if (linked) return NextResponse.json({ error: `${linked} evidence item(s) are linked from this location. Disable it instead, or delete those items first.` }, { status: 409 });
  const running = await prisma.evidenceJob.count({ where: { kind: "copy_from_location", status: { in: ["queued", "running"] }, params: { path: ["locationId"], equals: l.loc.id } } });
  if (running) return NextResponse.json({ error: "Copies from this location are still running." }, { status: 409 });
  await prisma.evidenceLocation.delete({ where: { id: l.loc.id } });
  await prisma.auditLog.create({
    data: { actorId: l.actor.id, actorEmail: l.actor.email, action: "delete", resourceType: "evidence_location", resourceId: l.loc.id, severity: "warning", metadata: { name: l.loc.name, path: l.loc.rootPath } },
  }).catch(() => {});
  return NextResponse.json({ ok: true });
}
