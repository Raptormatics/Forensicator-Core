/**
 * GET /api/cases/[id]/evidence?folderId=<id>
 * One folder of a case's Evidence Store: its subfolders, items, breadcrumb, the uploads in
 * progress into it (for resuming) and the organization's quota use.
 */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { evidenceActor, caseFor, folderFor, folderTrail, isClosed, jsonSafe } from "@/lib/evidence/access";
import { quotaFor, scopeOf, usageFor } from "@/lib/evidence/store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ id: string }> };

export async function GET(req: NextRequest, props: Params) {
  const { id } = await props.params;
  const who = await evidenceActor(req);
  if (who instanceof NextResponse) return who;
  const kase = await caseFor(who.actor, id);
  if (kase instanceof NextResponse) return kase;

  const folderId = req.nextUrl.searchParams.get("folderId") || null;
  const folder = await folderFor(kase.id, folderId);
  if (folder instanceof NextResponse) return folder;

  const scope = scopeOf(kase.organizationId);
  const [folders, items, uploads, totals, quota, usage, trail] = await Promise.all([
    prisma.evidenceFolder.findMany({
      where: { caseId: kase.id, parentId: folderId },
      orderBy: { name: "asc" },
      select: { id: true, name: true, createdAt: true, _count: { select: { items: true, children: true } } },
    }),
    prisma.evidenceItem.findMany({
      where: { caseId: kase.id, folderId },
      orderBy: { name: "asc" },
      select: { id: true, name: true, kind: true, sizeBytes: true, sha256: true, md5: true, sha1: true, hashStatus: true, createdAt: true, addedById: true, notes: true, storage: true, locationPath: true, derivedFromId: true, location: { select: { name: true } } },
    }),
    prisma.evidenceUpload.findMany({
      where: { caseId: kase.id, status: "uploading", folderId },
      orderBy: { createdAt: "asc" },
      select: { id: true, filename: true, relativePath: true, totalBytes: true, receivedBytes: true, uploadedById: true, expiresAt: true },
    }),
    prisma.evidenceItem.aggregate({ where: { caseId: kase.id }, _count: true, _sum: { sizeBytes: true } }),
    quotaFor(scope),
    usageFor(scope),
    folderTrail(folderId),
  ]);

  const adders = await prisma.user.findMany({
    where: { id: { in: [...new Set(items.map((i) => i.addedById))] } },
    select: { id: true, email: true, name: true },
  });
  const byId = new Map(adders.map((u) => [u.id, u.name || u.email]));

  return NextResponse.json(jsonSafe({
    case: { id: kase.id, caseSeq: kase.caseSeq, title: kase.title, closed: isClosed(kase) },
    folder: folder ? { id: folder.id, name: folder.name, parentId: folder.parentId } : null,
    trail,
    folders: folders.map((f) => ({ id: f.id, name: f.name, createdAt: f.createdAt, items: f._count.items, folders: f._count.children })),
    items: items.map((i) => ({ ...i, addedBy: byId.get(i.addedById) ?? null })),
    uploads: uploads.filter((u) => u.uploadedById === who.actor.id),
    caseTotals: { items: totals._count, bytes: totals._sum.sizeBytes ?? BigInt(0) },
    quota: { quotaBytes: quota, ...usage },
  }));
}
