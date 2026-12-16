/** PUT /api/reports/studio/[reportId]/working { content, base } — autosave the editor's
 *  content as the working copy of revision `base`. 409 when someone saved a newer revision. */
import { NextRequest, NextResponse } from "next/server";
import type { Prisma } from "@prisma/client";
import { prisma } from "@/lib/db/prisma";
import { loadReport } from "@/lib/report-studio/access";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ reportId: string }> };
const MAX_BYTES = 20 * 1024 * 1024;

export async function PUT(req: NextRequest, props: Params) {
  const { reportId } = await props.params;
  const l = await loadReport(req, reportId, { write: true });
  if (l instanceof NextResponse) return l;
  const raw = await req.text();
  if (raw.length > MAX_BYTES) return NextResponse.json({ error: "The report is too large (20 MB): use smaller images." }, { status: 413 });
  const body = JSON.parse(raw || "{}");
  if (body?.content?.type !== "doc") return NextResponse.json({ error: "Invalid content." }, { status: 400 });
  if (body.base !== l.report.latestRevision) {
    return NextResponse.json({ error: "A newer revision was saved by someone else.", latestRevision: l.report.latestRevision, code: "conflict" }, { status: 409 });
  }
  const now = new Date();
  const r = await prisma.caseReport.updateMany({
    where: { id: reportId, latestRevision: body.base, status: "draft" },
    data: { workingContent: body.content as Prisma.InputJsonValue, workingBase: body.base, workingById: l.who.actor.id, workingAt: now },
  });
  if (r.count === 0) return NextResponse.json({ error: "A newer revision was saved by someone else.", code: "conflict" }, { status: 409 });
  return NextResponse.json({ ok: true, savedAt: now.toISOString() });
}
