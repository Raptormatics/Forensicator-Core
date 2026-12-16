/** POST /api/reports/studio/[reportId]/export/preview  { revision?, rules: [ids], letterhead? }
 *  The report as it would be exported with these masking rules, as HTML with every replacement
 *  highlighted, the number of replacements per rule, and the token the masked export needs. */
import { NextRequest, NextResponse } from "next/server";
import { loadReport } from "@/lib/report-studio/access";
import { loadExportModel, previewToken } from "@/lib/report-studio/export-model";
import { maskModel } from "@/lib/report-studio/mask";
import { pickRules } from "@/lib/report-studio/export-run";
import { reportHtml } from "@/lib/report-studio/html";
import { loadLetterhead } from "@/lib/report-studio/letterhead";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ reportId: string }> };

export async function POST(req: NextRequest, props: Params) {
  const { reportId } = await props.params;
  const l = await loadReport(req, reportId);
  if (l instanceof NextResponse) return l;
  const body = await req.json().catch(() => ({}));
  const ids = Array.isArray(body.rules) ? body.rules.filter((x: unknown): x is string => typeof x === "string") : [];
  const model = await loadExportModel(l.report, l.kase, typeof body.revision === "string" || typeof body.revision === "number" ? String(body.revision) : null);
  if ("error" in model) return NextResponse.json({ error: model.error }, { status: model.status });
  const rules = await pickRules(l.kase, ids);
  if (!rules) return NextResponse.json({ error: "A masking rule was not found: it may have been deleted." }, { status: 409 });
  if (typeof body.letterhead === "string" && body.letterhead !== "none") {
    const lh = await loadLetterhead(l.kase.organizationId, body.letterhead);
    if (lh) model.brand = lh.brand;
  }
  const { model: masked, counts } = maskModel(model, rules, { highlight: true });
  return NextResponse.json({
    html: reportHtml(masked),
    counts: rules.map((r) => ({ id: r.id, find: r.find, replace: r.replace, count: counts[r.id] ?? 0 })),
    total: Object.values(counts).reduce((a, b) => a + b, 0),
    revision: model.revision, fromWorking: model.fromWorking,
    token: previewToken({ userId: l.who.actor.id, reportId, doc: model.doc, revision: model.revision, rules }),
  });
}
