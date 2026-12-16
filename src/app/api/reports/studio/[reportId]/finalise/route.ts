/** POST /api/reports/studio/[reportId]/finalise  { note? }
 *  Locks the latest revision as the next final version and stores its PDF and Word exports in
 *  the case's Evidence Store. With Enterprise review, an organisation can require approval
 *  first (finalisePolicy). */
import { NextRequest, NextResponse } from "next/server";
import { loadReport } from "@/lib/report-studio/access";
import { finaliseReport } from "@/lib/report-studio/finalise";
import { finalisePolicy } from "@/lib/report-studio/review";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
export const maxDuration = 300;

type Params = { params: Promise<{ reportId: string }> };

export async function POST(req: NextRequest, props: Params) {
  const { reportId } = await props.params;
  const l = await loadReport(req, reportId, { write: true });
  if (l instanceof NextResponse) return l;
  const body = await req.json().catch(() => ({}));
  const policy = await finalisePolicy(l.who.actor, l.report);
  if (!policy.allowed) return NextResponse.json({ error: policy.reason }, { status: 403 });
  const r = await finaliseReport({ report: l.report, kase: l.kase, actor: l.who.actor, custody: l.who.custody, note: typeof body.note === "string" ? body.note : null });
  if (!r.ok) return NextResponse.json({ error: r.error, code: r.code }, { status: r.status });
  return NextResponse.json(r);
}
