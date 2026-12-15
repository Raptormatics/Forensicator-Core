/**
 * GET /api/disk-analysis/images — every disk image in the Evidence Store of the cases the
 * caller can access (not archived), first segments only, with what is cached about each
 * (format, size, Windows volumes, shadow copies, verify result) and its latest analysis.
 */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { requireAuth, orgWhere } from "@/lib/auth/api-guard";
import { jsonSafe } from "@/lib/evidence/access";
import { jobSummary } from "@/lib/evidence/jobs";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/** E02…, EAB…, .002… are later segments of an image listed under its first file. */
const LATER_SEGMENT = /\.((E|Ex|L|Lx|S)(0[2-9]|[1-9]\d|[A-Z][B-Z]|[B-Z][A-Z])|0(0[2-9]|[1-9]\d)|[1-9]\d\d)$/i;

type Volume = { fs?: string | null; os?: string | null; windows?: boolean; shadowCopies?: unknown[]; logicalVolumes?: Volume[]; apfsVolumes?: Volume[] };
const nested = (vs: Volume[]): Volume[] => vs.flatMap((v) => [v, ...(v.logicalVolumes ?? []), ...(v.apfsVolumes ?? [])]);

export async function GET(req: NextRequest) {
  try {
    const actor = await requireAuth(req);
    const items = await prisma.evidenceItem.findMany({
      where: { ...orgWhere(actor), kind: "disk_image" },
      orderBy: { createdAt: "desc" },
      take: 1000,
      select: {
        id: true, caseId: true, name: true, sizeBytes: true, storage: true, hashStatus: true, sha256: true, createdAt: true,
        imageInfo: true, imageVerify: true, folderId: true, location: { select: { name: true } }, locationPath: true,
      },
    });
    const firsts = items.filter((i) => !LATER_SEGMENT.test(i.name));
    const [cases, jobs] = await Promise.all([
      prisma.case.findMany({ where: { id: { in: [...new Set(firsts.map((i) => i.caseId))] } }, select: { id: true, caseSeq: true, title: true, status: true, archivedAt: true } }),
      prisma.evidenceJob.findMany({ where: { itemId: { in: firsts.map((i) => i.id) }, kind: { in: ["analyse_image", "verify_image", "hash_linked"] } }, orderBy: { createdAt: "desc" } }),
    ]);
    const caseById = new Map(cases.map((c) => [c.id, c]));
    const images = firsts.filter((i) => caseById.get(i.caseId) && !caseById.get(i.caseId)!.archivedAt).map((i) => {
      const info = i.imageInfo as { format?: string; mediaSize?: number; volumes?: Volume[]; segmentNames?: string[] } | null;
      const mine = jobs.filter((j) => j.itemId === i.id);
      const { imageInfo: _info, imageVerify, ...rest } = i;
      return {
        ...rest,
        case: caseById.get(i.caseId),
        format: info?.format ?? null,
        mediaSize: info?.mediaSize ?? null,
        segments: info?.segmentNames?.length ?? null,
        fileSystems: [...new Set(nested(info?.volumes ?? []).map((v) => v.fs).filter((f) => f && f !== "lvm"))],
        windows: (info?.volumes ?? []).some((v) => v.windows),
        oses: [...new Set(nested(info?.volumes ?? []).map((v) => v.os ?? (v.windows ? "windows" : null)).filter(Boolean))],
        shadowCopies: (info?.volumes ?? []).reduce((n, v) => n + (v.shadowCopies?.length ?? 0), 0),
        verify: (imageVerify as { status?: string } | null)?.status ?? null,
        lastAnalysis: (() => { const a = mine.find((j) => j.kind === "analyse_image"); return a ? jobSummary(a) : null; })(),
        running: mine.filter((j) => j.status === "queued" || j.status === "running").map(jobSummary),
      };
    });
    return NextResponse.json(jsonSafe({ images }));
  } catch (err: unknown) {
    if (err && typeof err === "object" && "toResponse" in err) return (err as { toResponse(): Response }).toResponse();
    return NextResponse.json({ error: "server_error" }, { status: 500 });
  }
}
