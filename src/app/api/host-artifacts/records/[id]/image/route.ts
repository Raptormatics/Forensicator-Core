/**
 * GET /api/host-artifacts/records/[id]/image — the image an
 * ArtifactRecordEntry names in details.image: an RDP bitmap cache tile
 * collage or a thumbcache/iconcache entry, written by win-host-parse.py into
 * the file's record-images folder (see record-images.ts). The name comes from
 * the stored record, never the request, and is reduced to a bare file name.
 */
import { NextRequest, NextResponse } from "next/server";
import fs from "fs";
import path from "path";
import { prisma } from "@/lib/db/prisma";
import { requireAuth } from "@/lib/auth/api-guard";
import { actorOr401, guardOrgAccess } from "@/lib/auth/org-access";
import { recordImageDir } from "@/lib/windows-artifacts/record-images";

type Params = { params: Promise<{ id: string }> };

const TYPES: Record<string, string> = { ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".bmp": "image/bmp" };

export async function GET(req: NextRequest, props: Params) {
  const { id } = await props.params;
  const orgActor = await actorOr401(req);
  if (orgActor instanceof NextResponse) return orgActor;
  try {
    await requireAuth(req);
    const record = await prisma.artifactRecordEntry.findUnique({
      where: { id },
      select: { fileId: true, details: true, file: { select: { uploadId: true } } },
    });
    if (!record) return NextResponse.json({ error: "not_found" }, { status: 404 });
    const orgDenied = await guardOrgAccess(orgActor, { windowsArtifactUploadId: record.file.uploadId });
    if (orgDenied) return orgDenied;

    const image = (record.details as Record<string, unknown> | null)?.image;
    const name = typeof image === "string" ? path.basename(image) : "";
    const type = TYPES[path.extname(name).toLowerCase()];
    if (!name || !type) return NextResponse.json({ error: "no_image" }, { status: 404 });
    const filePath = path.join(await recordImageDir(record.fileId), name);
    if (!fs.existsSync(filePath)) return NextResponse.json({ error: "file_missing" }, { status: 404 });

    const bytes = fs.readFileSync(filePath);
    return new NextResponse(new Uint8Array(bytes), {
      headers: {
        "Content-Type": type,
        "Content-Length": String(bytes.length),
        "Cache-Control": "private, max-age=3600",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; sandbox",
      },
    });
  } catch (err: unknown) {
    if (err && typeof err === "object" && "toResponse" in err) return (err as { toResponse(): Response }).toResponse();
    return NextResponse.json({ error: "server_error" }, { status: 500 });
  }
}
