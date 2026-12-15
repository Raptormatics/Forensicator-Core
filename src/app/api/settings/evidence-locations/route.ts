/**
 * Settings > Evidence Storage > Evidence locations (instance administrators).
 *   GET  — the locations, whether each is reachable and (wrongly) writable, and how many
 *          items are linked from it.
 *   POST { name, path, organizationIds?, note? } — register a directory holding evidence.
 */
import { NextRequest, NextResponse } from "next/server";
import fs from "fs";
import { prisma } from "@/lib/db/prisma";
import { actorOr401, instanceAdminRequired } from "@/lib/auth/org-access";
import { isInstanceAdminActor } from "@/lib/auth/api-guard";
import { jsonSafe } from "@/lib/evidence/access";
import { locationWritable, validateLocationPath } from "@/lib/evidence/locations";
import { parseLocationInput } from "@/lib/evidence/location-input";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

async function admin(req: NextRequest) {
  const actor = await actorOr401(req);
  if (actor instanceof NextResponse) return actor;
  if (!isInstanceAdminActor(actor)) return instanceAdminRequired();
  return actor;
}

export async function GET(req: NextRequest) {
  const actor = await admin(req);
  if (actor instanceof NextResponse) return actor;
  const [locations, counts] = await Promise.all([
    prisma.evidenceLocation.findMany({ orderBy: { name: "asc" } }),
    prisma.evidenceItem.groupBy({ by: ["locationId"], where: { locationId: { not: null } }, _count: true }),
  ]);
  const linked = new Map(counts.map((c) => [c.locationId, c._count]));
  const rows = await Promise.all(locations.map(async (l) => {
    let available = true;
    try { await fs.promises.access(l.rootPath, fs.constants.R_OK | fs.constants.X_OK); } catch { available = false; }
    return { ...l, available, writable: available && (await locationWritable(l.rootPath)), linkedItems: linked.get(l.id) ?? 0 };
  }));
  return NextResponse.json(jsonSafe({ locations: rows }));
}

export async function POST(req: NextRequest) {
  const actor = await admin(req);
  if (actor instanceof NextResponse) return actor;
  const body = await req.json().catch(() => ({}));
  const checked = await validateLocationPath(body?.path);
  if (!checked.ok) return NextResponse.json({ error: checked.error }, { status: 400 });
  const input = await parseLocationInput(body, true);
  if ("error" in input) return NextResponse.json({ error: input.error }, { status: 400 });
  if (await prisma.evidenceLocation.findUnique({ where: { rootPath: checked.path } })) {
    return NextResponse.json({ error: "That directory is already a location." }, { status: 409 });
  }
  const loc = await prisma.evidenceLocation.create({ data: { name: input.name!, rootPath: checked.path, organizationIds: input.organizationIds ?? [], note: input.note ?? null } });
  await prisma.auditLog.create({
    data: { actorId: actor.id, actorEmail: actor.email, action: "create", resourceType: "evidence_location", resourceId: loc.id, severity: "info", metadata: { name: loc.name, path: loc.rootPath } },
  }).catch(() => {});
  return NextResponse.json(jsonSafe({ location: loc, writable: await locationWritable(loc.rootPath) }), { status: 201 });
}
