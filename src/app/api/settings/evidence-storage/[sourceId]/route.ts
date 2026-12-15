/**
 * PATCH  /api/settings/evidence-storage/[sourceId] { name?, organizationIds?, reserveGb?, acceptsNew? }
 * DELETE /api/settings/evidence-storage/[sourceId] — only a source that holds no evidence and
 *        has no upload in progress. Its directory is left as it is.
 * The path of a source can't change: stored evidence is addressed relative to it.
 */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { actorOr401, instanceAdminRequired } from "@/lib/auth/org-access";
import { isInstanceAdminActor } from "@/lib/auth/api-guard";
import { jsonSafe } from "@/lib/evidence/access";
import { parseSourceInput } from "@/lib/evidence/source-input";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ sourceId: string }> };

async function admin(req: NextRequest) {
  const actor = await actorOr401(req);
  if (actor instanceof NextResponse) return actor;
  if (!isInstanceAdminActor(actor)) return instanceAdminRequired();
  return actor;
}

export async function PATCH(req: NextRequest, props: Params) {
  const { sourceId } = await props.params;
  const actor = await admin(req);
  if (actor instanceof NextResponse) return actor;
  const source = await prisma.evidenceStorageSource.findUnique({ where: { id: sourceId } }).catch(() => null);
  if (!source) return NextResponse.json({ error: "Storage source not found" }, { status: 404 });
  const body = await req.json().catch(() => ({}));
  if (body?.path !== undefined && body.path !== source.path) {
    return NextResponse.json({ error: "A source's path can't be changed. Add a new source and stop new evidence going to this one instead." }, { status: 400 });
  }
  const input = await parseSourceInput(body, false);
  if ("error" in input) return NextResponse.json({ error: input.error }, { status: 400 });
  const updated = await prisma.evidenceStorageSource.update({ where: { id: source.id }, data: input });
  await prisma.auditLog.create({
    data: { actorId: actor.id, actorEmail: actor.email, action: "update", resourceType: "evidence_storage_source", resourceId: source.id, severity: "info", metadata: jsonSafe(input) as object },
  }).catch(() => {});
  return NextResponse.json(jsonSafe({ source: updated }));
}

export async function DELETE(req: NextRequest, props: Params) {
  const { sourceId } = await props.params;
  const actor = await admin(req);
  if (actor instanceof NextResponse) return actor;
  const source = await prisma.evidenceStorageSource.findUnique({ where: { id: sourceId } }).catch(() => null);
  if (!source) return NextResponse.json({ error: "Storage source not found" }, { status: 404 });
  const [blobs, uploads] = await Promise.all([
    prisma.evidenceBlob.count({ where: { sourceId: source.id } }),
    prisma.evidenceUpload.count({ where: { sourceId: source.id, status: "uploading" } }),
  ]);
  if (blobs || uploads) {
    return NextResponse.json({ error: `This source still holds ${blobs} stored file(s)${uploads ? ` and ${uploads} upload(s) in progress` : ""}. Turn off "Accepts new evidence" to stop it filling up; it can be removed once it is empty.` }, { status: 409 });
  }
  if ((await prisma.evidenceStorageSource.count()) === 1) {
    return NextResponse.json({ error: "This is the only storage source. Add another one before removing it." }, { status: 409 });
  }
  await prisma.evidenceUpload.deleteMany({ where: { sourceId: source.id } });
  await prisma.evidenceStorageSource.delete({ where: { id: source.id } });
  await prisma.auditLog.create({
    data: { actorId: actor.id, actorEmail: actor.email, action: "delete", resourceType: "evidence_storage_source", resourceId: source.id, severity: "warning", metadata: { name: source.name, path: source.path } },
  }).catch(() => {});
  return NextResponse.json({ ok: true });
}
