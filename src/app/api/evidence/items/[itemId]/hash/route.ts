/** POST /api/evidence/items/[itemId]/hash — hash a linked item again (after a failed or
 *  interrupted hash). */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { evidenceActor, itemFor, isClosed, jsonSafe } from "@/lib/evidence/access";
import { createEvidenceJob, jobSummary } from "@/lib/evidence/jobs";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ itemId: string }> };

export async function POST(req: NextRequest, props: Params) {
  const { itemId } = await props.params;
  const who = await evidenceActor(req, { write: true });
  if (who instanceof NextResponse) return who;
  const loaded = await itemFor(who.actor, itemId);
  if (loaded instanceof NextResponse) return loaded;
  const { item, kase } = loaded;
  if (isClosed(kase)) return NextResponse.json({ error: "This case is closed." }, { status: 403 });
  if (item.storage !== "linked") return NextResponse.json({ error: "Only linked items are hashed in the background." }, { status: 400 });
  if (item.sha256) return NextResponse.json({ error: "This item is already hashed." }, { status: 409 });
  const running = await prisma.evidenceJob.findFirst({ where: { itemId: item.id, kind: "hash_linked", status: { in: ["queued", "running"] } } });
  if (running) return NextResponse.json(jsonSafe({ job: jobSummary(running) }), { status: 202 });
  await prisma.evidenceItem.update({ where: { id: item.id }, data: { hashStatus: "pending" } });
  const job = await createEvidenceJob({ caseId: kase.id, organizationId: kase.organizationId, kind: "hash_linked", itemId: item.id, totalBytes: item.sizeBytes, actor: { ...who.custody, id: who.actor.id }, params: {}, label: `Hash ${item.name}` });
  return NextResponse.json(jsonSafe({ job: jobSummary(job) }), { status: 202 });
}
