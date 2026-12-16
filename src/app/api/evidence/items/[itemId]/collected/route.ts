/**
 * GET /api/evidence/items/[itemId]/collected?q=&offset= — the files collected from a disk image
 * into its case's Evidence Store (by Collect in the disk explorer, deleted-file recovery or
 * Analyse image), newest first, with the folder each is in and where in the image it came from.
 */
import { NextRequest, NextResponse } from "next/server";
import { Prisma } from "@prisma/client";
import { prisma } from "@/lib/db/prisma";
import { evidenceActor, itemFor, jsonSafe } from "@/lib/evidence/access";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const PAGE = 100;
type Params = { params: Promise<{ itemId: string }> };
type From = { volume?: string; volumeLabel?: string; path?: string; stream?: string | null };

export async function GET(req: NextRequest, props: Params) {
  const { itemId } = await props.params;
  const who = await evidenceActor(req);
  if (who instanceof NextResponse) return who;
  const loaded = await itemFor(who.actor, itemId);
  if (loaded instanceof NextResponse) return loaded;
  const { item } = loaded;

  const sp = req.nextUrl.searchParams;
  const q = (sp.get("q") ?? "").trim().slice(0, 200);
  const offset = Math.max(0, Math.min(1_000_000, Number(sp.get("offset")) || 0));
  const all: Prisma.EvidenceItemWhereInput = { caseId: item.caseId, derivedFromId: item.id };
  const where: Prisma.EvidenceItemWhereInput = q
    ? { ...all, OR: [{ name: { contains: q, mode: "insensitive" } }, { derivedFrom: { path: ["path"], string_contains: q } }] }
    : all;

  const [totals, matching, items] = await Promise.all([
    prisma.evidenceItem.aggregate({ where: all, _count: true, _sum: { sizeBytes: true } }),
    q ? prisma.evidenceItem.count({ where }) : null,
    prisma.evidenceItem.findMany({
      where, orderBy: [{ createdAt: "desc" }, { name: "asc" }], skip: offset, take: PAGE,
      select: { id: true, name: true, sizeBytes: true, sha256: true, hashStatus: true, createdAt: true, folderId: true, derivedFrom: true },
    }),
  ]);

  // Folder paths, walking up a level at a time for all the folders on this page at once.
  const folders = new Map<string, { name: string; parentId: string | null }>();
  let want = [...new Set(items.map((i) => i.folderId).filter((f): f is string => !!f))];
  for (let depth = 0; want.length && depth < 64; depth++) {
    const rows = await prisma.evidenceFolder.findMany({ where: { id: { in: want } }, select: { id: true, name: true, parentId: true } });
    for (const r of rows) folders.set(r.id, { name: r.name, parentId: r.parentId });
    want = [...new Set(rows.map((r) => r.parentId).filter((p): p is string => !!p && !folders.has(p)))];
  }
  const pathOf = (id: string | null) => {
    const names: string[] = [];
    for (let f = id ? folders.get(id) : undefined, n = 0; f && n < 64; f = f.parentId ? folders.get(f.parentId) : undefined, n++) names.unshift(f.name);
    return "/" + names.join("/");
  };

  return NextResponse.json(jsonSafe({
    total: totals._count,
    totalBytes: totals._sum.sizeBytes ?? BigInt(0),
    matching: matching ?? totals._count,
    offset, pageSize: PAGE,
    items: items.map((i) => {
      const from = (i.derivedFrom ?? {}) as From; // single files collected before 1.4.26 have "//Windows/…"
      return {
        id: i.id, name: i.name, sizeBytes: i.sizeBytes, sha256: i.sha256, hashStatus: i.hashStatus, createdAt: i.createdAt,
        folderId: i.folderId, folderPath: pathOf(i.folderId),
        from: { volume: from.volume ?? null, volumeLabel: from.volumeLabel ?? null, path: from.path ? from.path.replace(/^\/+/, "/") : null, stream: from.stream ?? null },
      };
    }),
  }));
}
