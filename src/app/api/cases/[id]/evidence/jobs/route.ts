/** GET /api/cases/[id]/evidence/jobs — the case's evidence jobs still running, and the most
 *  recent finished ones (copies, hashing, collecting from images, verifying images). */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { evidenceActor, caseFor, jsonSafe } from "@/lib/evidence/access";
import { jobSummary } from "@/lib/evidence/jobs";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ id: string }> };

export async function GET(req: NextRequest, props: Params) {
  const { id } = await props.params;
  const who = await evidenceActor(req);
  if (who instanceof NextResponse) return who;
  const kase = await caseFor(who.actor, id);
  if (kase instanceof NextResponse) return kase;
  const [active, recent] = await Promise.all([
    prisma.evidenceJob.findMany({ where: { caseId: kase.id, status: { in: ["queued", "running"] } }, orderBy: { createdAt: "asc" }, take: 200 }),
    prisma.evidenceJob.findMany({ where: { caseId: kase.id, status: { in: ["done", "failed"] } }, orderBy: { finishedAt: "desc" }, take: 30 }),
  ]);
  return NextResponse.json(jsonSafe({ active: active.map(jobSummary), recent: recent.map(jobSummary) }));
}
