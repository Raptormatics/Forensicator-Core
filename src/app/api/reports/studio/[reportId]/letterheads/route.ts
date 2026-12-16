/** GET /api/reports/studio/[reportId]/letterheads — the letterheads of the report's organisation,
 *  for the export dialog (Enterprise; Core has none and says so). */
import { NextRequest, NextResponse } from "next/server";
import { loadReport } from "@/lib/report-studio/access";
import { LETTERHEADS_AVAILABLE, listLetterheads } from "@/lib/report-studio/letterhead";

export const dynamic = "force-dynamic";

type Params = { params: Promise<{ reportId: string }> };

export async function GET(req: NextRequest, props: Params) {
  const { reportId } = await props.params;
  const l = await loadReport(req, reportId);
  if (l instanceof NextResponse) return l;
  return NextResponse.json({ available: LETTERHEADS_AVAILABLE, letterheads: await listLetterheads(l.kase.organizationId) });
}
