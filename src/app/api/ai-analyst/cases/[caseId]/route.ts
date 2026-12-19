/** GET /api/ai-analyst/cases/[caseId] — the case, what it holds per source (the context chips)
 *  and its AI conversations. */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { analystCase, caseRef } from "@/lib/ai-analyst/access";
import { isClosed } from "@/lib/evidence/access";
import { CaseContext, caseManifest } from "@/lib/ai-analyst/sources";
import { ensureAnalystWorker } from "@/lib/jobs/ai-analyst-worker";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ caseId: string }> };

export async function GET(req: NextRequest, props: Params) {
  const { caseId } = await props.params;
  const l = await analystCase(req, caseId);
  if (l instanceof NextResponse) return l;
  ensureAnalystWorker();
  const [manifest, conversations] = await Promise.all([
    caseManifest(new CaseContext(caseId)),
    prisma.aiConversation.findMany({
      where: { OR: [{ caseId }, { comparedCaseIds: { has: caseId } }] }, orderBy: { updatedAt: "desc" }, take: 100,
      select: { id: true, caseId: true, comparedCaseIds: true, title: true, createdByEmail: true, createdAt: true, updatedAt: true, _count: { select: { messages: true } } },
    }),
  ]);
  return NextResponse.json({
    case: { id: l.kase.id, ref: caseRef(l.kase), title: l.kase.title, closed: isClosed(l.kase) },
    manifest,
    conversations: conversations.map((c) => ({ id: c.id, caseId: c.caseId, cases: 1 + c.comparedCaseIds.length, title: c.title, createdBy: c.createdByEmail, createdAt: c.createdAt, updatedAt: c.updatedAt, questions: Math.ceil(c._count.messages / 2) })),
  });
}
