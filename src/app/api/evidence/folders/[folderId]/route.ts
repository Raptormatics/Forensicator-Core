/**
 * PATCH  /api/evidence/folders/[folderId] { name?, parentId? } — rename or move a folder.
 * DELETE /api/evidence/folders/[folderId] — delete an empty folder.
 */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { evidenceActor, caseFor, folderFor } from "@/lib/evidence/access";
import { guardCaseOpen } from "@/lib/cases/case-lock";
import { cleanName } from "@/lib/evidence/store";
import { withSessionLock } from "@/lib/shared/chunked-upload-state";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ folderId: string }> };

async function load(req: NextRequest, folderId: string, action: string) {
  const who = await evidenceActor(req, { write: true });
  if (who instanceof NextResponse) return who;
  const folder = await prisma.evidenceFolder.findUnique({ where: { id: folderId } }).catch(() => null);
  if (!folder) return NextResponse.json({ error: "Folder not found" }, { status: 404 });
  const kase = await caseFor(who.actor, folder.caseId);
  if (kase instanceof NextResponse) return kase;
  const closed = await guardCaseOpen({ caseId: kase.id }, action);
  if (closed) return closed;
  return { folder, kase };
}

export async function PATCH(req: NextRequest, props: Params) {
  const { folderId } = await props.params;
  const loaded = await load(req, folderId, "changing evidence folders");
  if (loaded instanceof NextResponse) return loaded;
  const { folder, kase } = loaded;
  const body = await req.json().catch(() => ({}));

  const name = body?.name === undefined ? folder.name : cleanName(body.name);
  if (!name) return NextResponse.json({ error: "Enter a folder name without / or \\ (up to 255 characters)." }, { status: 400 });
  const parentId = body?.parentId === undefined ? folder.parentId : (typeof body.parentId === "string" && body.parentId ? body.parentId : null);
  if (parentId !== folder.parentId) {
    const parent = await folderFor(kase.id, parentId);
    if (parent instanceof NextResponse) return parent;
    // Refuse moving a folder into itself or one of its own subfolders.
    for (let id: string | null = parentId, depth = 0; id && depth < 64; depth++) {
      if (id === folder.id) return NextResponse.json({ error: "A folder can't be moved into itself or one of its subfolders." }, { status: 400 });
      id = (await prisma.evidenceFolder.findUnique({ where: { id }, select: { parentId: true } }))?.parentId ?? null;
    }
  }

  return withSessionLock(`evidence-folders:${kase.id}`, async () => {
    const clash = await prisma.evidenceFolder.findFirst({ where: { caseId: kase.id, parentId, name, id: { not: folder.id } } });
    if (clash) return NextResponse.json({ error: `A folder named "${name}" already exists there.` }, { status: 409 });
    const updated = await prisma.evidenceFolder.update({ where: { id: folder.id }, data: { name, parentId } });
    return NextResponse.json({ folder: updated });
  });
}

export async function DELETE(req: NextRequest, props: Params) {
  const { folderId } = await props.params;
  const loaded = await load(req, folderId, "deleting evidence folders");
  if (loaded instanceof NextResponse) return loaded;
  const { folder } = loaded;
  const [items, children, uploads] = await Promise.all([
    prisma.evidenceItem.count({ where: { folderId: folder.id } }),
    prisma.evidenceFolder.count({ where: { parentId: folder.id } }),
    prisma.evidenceUpload.count({ where: { folderId: folder.id, status: "uploading" } }),
  ]);
  if (items || children || uploads) {
    return NextResponse.json({ error: "Only an empty folder can be deleted: move or delete its contents first." }, { status: 409 });
  }
  await prisma.evidenceFolder.delete({ where: { id: folder.id } });
  return NextResponse.json({ ok: true });
}
