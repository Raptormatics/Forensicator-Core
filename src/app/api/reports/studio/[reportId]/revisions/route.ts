/** POST /api/reports/studio/[reportId]/revisions { content, comment?, base, aiAssisted? } — save
 *  a new revision (immutable). 409 when `base` is no longer the latest revision. */
import { NextRequest, NextResponse } from "next/server";
import { Prisma } from "@prisma/client";
import { prisma } from "@/lib/db/prisma";
import { jsonSafe } from "@/lib/evidence/access";
import { loadReport } from "@/lib/report-studio/access";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ reportId: string }> };

export async function POST(req: NextRequest, props: Params) {
  const { reportId } = await props.params;
  const l = await loadReport(req, reportId, { write: true });
  if (l instanceof NextResponse) return l;
  const raw = await req.text();
  if (raw.length > 20 * 1024 * 1024) return NextResponse.json({ error: "The report is too large (20 MB): use smaller images." }, { status: 413 });
  const body = JSON.parse(raw || "{}");
  if (body?.content?.type !== "doc") return NextResponse.json({ error: "Invalid content." }, { status: 400 });
  try {
    const rev = await prisma.$transaction(async (tx) => {
      const r = await tx.caseReport.updateMany({
        where: { id: reportId, latestRevision: body.base, status: { not: "final" } },
        data: { latestRevision: { increment: 1 }, workingContent: Prisma.DbNull, workingBase: null, workingById: null, workingAt: null },
      });
      if (r.count === 0) throw new Error("conflict");
      return tx.caseReportRevision.create({
        data: { reportId, number: body.base + 1, content: body.content as Prisma.InputJsonValue, comment: typeof body.comment === "string" && body.comment.trim() ? body.comment.trim().slice(0, 500) : null, aiAssisted: body.aiAssisted === true, createdById: l.who.actor.id },
      });
    });
    return NextResponse.json(jsonSafe({ revision: { number: rev.number, comment: rev.comment, createdAt: rev.createdAt } }), { status: 201 });
  } catch (e) {
    if ((e as Error).message === "conflict") return NextResponse.json({ error: "A newer revision was saved by someone else.", code: "conflict" }, { status: 409 });
    throw e;
  }
}
