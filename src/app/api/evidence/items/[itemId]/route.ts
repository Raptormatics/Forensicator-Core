/**
 * GET    /api/evidence/items/[itemId] — the item, where it is stored and its custody log.
 * PATCH  /api/evidence/items/[itemId] { name?, folderId?, notes? } — rename, move, annotate.
 * DELETE /api/evidence/items/[itemId] — delete it (the bytes go when no other item uses them).
 */
import { NextRequest, NextResponse } from "next/server";
import fs from "fs";
import { prisma } from "@/lib/db/prisma";
import { evidenceActor, itemFor, folderFor, folderTrail, isClosed, jsonSafe } from "@/lib/evidence/access";
import { guardCaseOpen, guardDeletion } from "@/lib/cases/case-lock";
import { absolutePath, cleanName, logCustody, scopeOf } from "@/lib/evidence/store";
import { withSessionLock } from "@/lib/shared/chunked-upload-state";
import { jobSummary } from "@/lib/evidence/jobs";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ itemId: string }> };

export async function GET(req: NextRequest, props: Params) {
  const { itemId } = await props.params;
  const who = await evidenceActor(req);
  if (who instanceof NextResponse) return who;
  const loaded = await itemFor(who.actor, itemId);
  if (loaded instanceof NextResponse) return loaded;
  const { item, kase } = loaded;
  const [custody, trail, addedBy, derivedFromItem, jobs] = await Promise.all([
    prisma.evidenceCustodyEvent.findMany({ where: { itemId: item.id }, orderBy: { at: "asc" } }),
    folderTrail(item.folderId),
    prisma.user.findUnique({ where: { id: item.addedById }, select: { email: true, name: true } }),
    item.derivedFromId ? prisma.evidenceItem.findUnique({ where: { id: item.derivedFromId }, select: { id: true, name: true } }) : null,
    prisma.evidenceJob.findMany({ where: { itemId: item.id }, orderBy: { createdAt: "desc" }, take: 10 }),
  ]);
  const { blob, location, imageInfo: _info, ...rest } = item;
  return NextResponse.json(jsonSafe({
    item: { ...rest, addedBy: addedBy ? addedBy.name || addedBy.email : null, hasImageInfo: !!_info },
    storage: blob
      ? { kind: "stored", source: blob.source.name, sourceId: blob.sourceId }
      : location || item.locationId
        ? { kind: "linked", location: location?.name ?? "(removed location)", locationId: item.locationId, path: item.locationPath, locationEnabled: location?.enabled ?? false }
        : null,
    derivedFromItem,
    jobs: jobs.map(jobSummary),
    trail,
    custody,
    case: { id: kase.id, closed: isClosed(kase) },
  }));
}

export async function PATCH(req: NextRequest, props: Params) {
  const { itemId } = await props.params;
  const who = await evidenceActor(req, { write: true });
  if (who instanceof NextResponse) return who;
  const loaded = await itemFor(who.actor, itemId);
  if (loaded instanceof NextResponse) return loaded;
  const { item, kase } = loaded;
  const closed = await guardCaseOpen({ caseId: kase.id }, "changing evidence");
  if (closed) return closed;

  const body = await req.json().catch(() => ({}));
  const data: { name?: string; folderId?: string | null; notes?: string | null } = {};
  const events: { action: string; details: Record<string, unknown> }[] = [];

  if (body?.name !== undefined) {
    const name = cleanName(body.name);
    if (!name) return NextResponse.json({ error: "Enter a name without / or \\ (up to 255 characters)." }, { status: 400 });
    if (name !== item.name) { data.name = name; events.push({ action: "renamed", details: { from: item.name, to: name } }); }
  }
  if (body?.folderId !== undefined) {
    const folderId = typeof body.folderId === "string" && body.folderId ? body.folderId : null;
    const folder = await folderFor(kase.id, folderId);
    if (folder instanceof NextResponse) return folder;
    if (folderId !== item.folderId) {
      data.folderId = folderId;
      const [from, to] = await Promise.all([folderTrail(item.folderId), folderTrail(folderId)]);
      events.push({ action: "moved", details: { from: "/" + from.map((f) => f.name).join("/"), to: "/" + to.map((f) => f.name).join("/") } });
    }
  }
  if (body?.notes !== undefined) {
    const notes = typeof body.notes === "string" ? body.notes.slice(0, 20000) : null;
    if ((notes || null) !== (item.notes || null)) { data.notes = notes || null; events.push({ action: "notes_changed", details: {} }); }
  }
  if (events.length === 0) return NextResponse.json(jsonSafe({ item }));

  const targetFolder = data.folderId !== undefined ? data.folderId : item.folderId;
  const targetName = data.name ?? item.name;
  if (data.name !== undefined || data.folderId !== undefined) {
    const clash = await prisma.evidenceItem.findFirst({ where: { caseId: kase.id, folderId: targetFolder, name: targetName, id: { not: item.id } } });
    if (clash) return NextResponse.json({ error: `An item named "${targetName}" already exists there.` }, { status: 409 });
  }

  const updated = await prisma.$transaction(async (tx) => {
    const u = await tx.evidenceItem.update({ where: { id: item.id }, data });
    for (const e of events) await logCustody(tx, { itemId: item.id, caseId: kase.id, action: e.action, actor: who.custody, details: e.details });
    return u;
  });
  return NextResponse.json(jsonSafe({ item: updated }));
}

export async function DELETE(req: NextRequest, props: Params) {
  const { itemId } = await props.params;
  const who = await evidenceActor(req, { write: true });
  if (who instanceof NextResponse) return who;
  const loaded = await itemFor(who.actor, itemId);
  if (loaded instanceof NextResponse) return loaded;
  const { item, kase } = loaded;
  const blocked = await guardDeletion({ caseId: kase.id }, "deleting evidence");
  if (blocked) return blocked;

  const orphanBlob = await withSessionLock(`evidence-blob:${scopeOf(item.organizationId)}:${item.sha256 ?? item.id}`, () => prisma.$transaction(async (tx) => {
    await logCustody(tx, {
      itemId: item.id, caseId: kase.id, action: "deleted", actor: who.custody,
      details: { name: item.name, sha256: item.sha256, sizeBytes: item.sizeBytes.toString(), ...(item.storage === "linked" ? { linkedFrom: item.location?.name ?? item.locationId, locationPath: item.locationPath } : {}) },
    });
    await tx.evidenceItem.delete({ where: { id: item.id } });
    if (!item.blobId) return null;
    const others = await tx.evidenceItem.count({ where: { blobId: item.blobId } });
    if (others > 0) return null;
    await tx.evidenceBlob.delete({ where: { id: item.blobId } });
    return item.blob;
  }));
  if (orphanBlob) {
    const file = absolutePath(orphanBlob.source, orphanBlob.relPath);
    await fs.promises.chmod(file, 0o640).catch(() => {});
    await fs.promises.unlink(file).catch((e) => console.error("[evidence] could not remove blob file", file, e));
  }
  return NextResponse.json({ ok: true });
}
