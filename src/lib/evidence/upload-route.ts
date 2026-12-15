/** Loads an Evidence Store upload for its chunk/complete/status routes: only its uploader
 *  may touch it, and an expired one is reported as such. */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { evidenceActor, caseFor } from "./access";

export async function loadUpload(req: NextRequest, uploadId: string) {
  const who = await evidenceActor(req, { write: true });
  if (who instanceof NextResponse) return who;
  const upload = await prisma.evidenceUpload.findUnique({ where: { id: uploadId }, include: { source: true } }).catch(() => null);
  if (!upload || upload.uploadedById !== who.actor.id) return NextResponse.json({ error: "Upload not found" }, { status: 404 });
  const kase = await caseFor(who.actor, upload.caseId);
  if (kase instanceof NextResponse) return kase;
  return { who, upload, kase };
}

export function inactive(upload: { status: string; expiresAt: Date }): NextResponse | null {
  if (upload.status !== "uploading") return NextResponse.json({ error: `This upload is already ${upload.status}.`, code: "upload_not_active" }, { status: 409 });
  if (upload.expiresAt.getTime() < Date.now()) return NextResponse.json({ error: "This upload has expired. Start it again.", code: "upload_expired" }, { status: 410 });
  return null;
}
