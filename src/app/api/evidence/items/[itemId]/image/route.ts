/**
 * GET  /api/evidence/items/[itemId]/image[?refresh=1] — the disk image's format, size,
 *      segments, partitions and file systems, the hashes and acquisition details stored in
 *      an E01, and the result of the last full verify. Cached on the item after first read.
 * POST /api/evidence/items/[itemId]/image { action: "verify" } — read the whole image in
 *      the background and compare it with the hash stored in it (E01), or just compute it.
 */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { isClosed, jsonSafe } from "@/lib/evidence/access";
import { imageInfo } from "@/lib/evidence/image";
import { imageErrorResponse, loadImageItem } from "@/lib/evidence/image-route";
import { notHashedYet } from "@/lib/evidence/item-file";
import { createEvidenceJob, jobSummary } from "@/lib/evidence/jobs";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ itemId: string }> };

export async function GET(req: NextRequest, props: Params) {
  const { itemId } = await props.params;
  const l = await loadImageItem(req, itemId);
  if (l instanceof NextResponse) return l;
  try {
    const info = await imageInfo(l.item, req.nextUrl.searchParams.get("refresh") === "1");
    const verifyJob = await prisma.evidenceJob.findFirst({ where: { itemId: l.item.id, kind: "verify_image", status: { in: ["queued", "running"] } } });
    return NextResponse.json(jsonSafe({
      item: { id: l.item.id, name: l.item.name, caseId: l.item.caseId, sizeBytes: l.item.sizeBytes, sha256: l.item.sha256, storage: l.item.storage },
      info, verify: l.item.imageVerify, verifyJob: verifyJob ? jobSummary(verifyJob) : null, closed: isClosed(l.kase),
    }));
  } catch (e) {
    return imageErrorResponse(e);
  }
}

export async function POST(req: NextRequest, props: Params) {
  const { itemId } = await props.params;
  const l = await loadImageItem(req, itemId, { write: true });
  if (l instanceof NextResponse) return l;
  if (isClosed(l.kase)) return NextResponse.json({ error: "This case is closed: reopen it to verify images." }, { status: 403 });
  const body = await req.json().catch(() => ({}));
  if (body?.action !== "verify") return NextResponse.json({ error: "Unknown action." }, { status: 400 });
  const pending = notHashedYet(l.item);
  if (pending) return NextResponse.json({ error: pending }, { status: 409 });
  const running = await prisma.evidenceJob.findFirst({ where: { itemId: l.item.id, kind: "verify_image", status: { in: ["queued", "running"] } } });
  if (running) return NextResponse.json(jsonSafe({ job: jobSummary(running) }), { status: 202 });
  try {
    const info = await imageInfo(l.item);
    const job = await createEvidenceJob({
      caseId: l.kase.id, organizationId: l.kase.organizationId, kind: "verify_image", itemId: l.item.id,
      totalBytes: BigInt(info.mediaSize ?? 0), actor: { ...l.who.custody, id: l.who.actor.id }, params: {}, label: `Verify ${l.item.name}`,
    });
    return NextResponse.json(jsonSafe({ job: jobSummary(job) }), { status: 202 });
  } catch (e) {
    return imageErrorResponse(e);
  }
}
