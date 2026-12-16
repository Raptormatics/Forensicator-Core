/** GET /api/reports/studio/[reportId]/revisions/[number] — one saved revision's content. */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { jsonSafe } from "@/lib/evidence/access";
import { loadReport } from "@/lib/report-studio/access";

export const dynamic = "force-dynamic";

type Params = { params: Promise<{ reportId: string; number: string }> };

export async function GET(req: NextRequest, props: Params) {
  const { reportId, number } = await props.params;
  const l = await loadReport(req, reportId);
  if (l instanceof NextResponse) return l;
  const rev = await prisma.caseReportRevision.findUnique({ where: { reportId_number: { reportId, number: Number(number) || 0 } } });
  if (!rev) return NextResponse.json({ error: "Revision not found" }, { status: 404 });
  return NextResponse.json(jsonSafe({ revision: rev }));
}
