/** POST /api/reports/studio/[reportId]/live { kind, params, title? } — a live block built (or
 *  refreshed) from the case's current data. */
import { NextRequest, NextResponse } from "next/server";
import { jsonSafe } from "@/lib/evidence/access";
import { loadReport } from "@/lib/report-studio/access";
import { loadCaseData } from "@/lib/report-studio/case-data";
import { buildLive } from "@/lib/report-studio/live-blocks";
import { langOf } from "@/lib/report-studio/i18n";
import { LIVE_TITLES, type LiveKind } from "@/lib/report-studio/doc";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ reportId: string }> };

export async function POST(req: NextRequest, props: Params) {
  const { reportId } = await props.params;
  const l = await loadReport(req, reportId);
  if (l instanceof NextResponse) return l;
  const body = await req.json().catch(() => ({}));
  const kind = body?.kind as LiveKind;
  if (!(kind in LIVE_TITLES)) return NextResponse.json({ error: "Unknown table kind." }, { status: 400 });
  const params = body?.params && typeof body.params === "object" ? body.params : {};
  const attrs = buildLive(kind, params, await loadCaseData(l.kase.id), typeof body?.title === "string" && body.title ? body.title.slice(0, 200) : undefined, langOf(l.report.language));
  return NextResponse.json(jsonSafe({ attrs }));
}
