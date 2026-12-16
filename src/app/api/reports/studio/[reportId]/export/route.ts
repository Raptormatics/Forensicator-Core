/** GET /api/reports/studio/[reportId]/export?format=pdf|docx|html|md&revision=<n>|working
 *    &letterhead=<id>|default|none  (Enterprise; default when not given)
 *    &rules=<id>,<id>&token=<preview token>  (masking: the token from the masked preview)
 *
 *  The report in one format. Default: what the editor has open (the working copy when current,
 *  else the latest revision). A masked export is refused without the token of a preview of the
 *  same content and rules by the same user. Every export is recorded with its SHA-256. */
import crypto from "crypto";
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { loadReport } from "@/lib/report-studio/access";
import { EXPORT_FORMATS, exportFileName, loadExportModel, previewTokenValid, type ExportFormat } from "@/lib/report-studio/export-model";
import { maskModel } from "@/lib/report-studio/mask";
import { pickRules, render } from "@/lib/report-studio/export-run";
import { loadLetterhead } from "@/lib/report-studio/letterhead";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ reportId: string }> };

export async function GET(req: NextRequest, props: Params) {
  const { reportId } = await props.params;
  const l = await loadReport(req, reportId);
  if (l instanceof NextResponse) return l;
  const sp = req.nextUrl.searchParams;
  const format = (sp.get("format") ?? "pdf") as ExportFormat;
  if (!(format in EXPORT_FORMATS)) return NextResponse.json({ error: "Export as pdf, docx, html or md." }, { status: 400 });

  const model = await loadExportModel(l.report, l.kase, sp.get("revision"));
  if ("error" in model) return NextResponse.json({ error: model.error }, { status: model.status });

  const ruleIds = (sp.get("rules") ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  const rules = await pickRules(l.kase, ruleIds);
  if (!rules) return NextResponse.json({ error: "A masking rule was not found: it may have been deleted. Preview again." }, { status: 409 });
  if (rules.length && !previewTokenValid(sp.get("token"), { userId: l.who.actor.id, reportId, doc: model.doc, revision: model.revision, rules })) {
    return NextResponse.json({ error: "Preview the masked report before exporting it: the report or the rules changed since the preview, or the preview is over an hour old." }, { status: 409 });
  }

  const lh = sp.get("letterhead") ?? "default";
  const letterhead = lh !== "none" ? await loadLetterhead(l.kase.organizationId, lh) : null;
  if (lh !== "none" && lh !== "default" && !letterhead) return NextResponse.json({ error: "Letterhead not found" }, { status: 404 });
  if (letterhead) model.brand = letterhead.brand;

  const { model: out, counts } = maskModel(model, rules);
  const file = await render(format, out, format === "docx" ? letterhead?.docx ?? null : null);
  const sha256 = crypto.createHash("sha256").update(file).digest("hex");

  await prisma.caseReportExport.create({
    data: {
      reportId, revision: model.revision, fromWorking: model.fromWorking, format, sha256, sizeBytes: file.length,
      letterheadId: letterhead?.id ?? null, createdById: l.who.actor.id,
      masked: rules.length ? { rules: rules.map((r) => ({ id: r.id, find: r.find, replace: r.replace, kind: r.kind, caseSensitive: r.caseSensitive, scope: r.scope })), counts } : undefined,
    },
  });
  await prisma.auditLog.create({
    data: {
      actorId: l.who.actor.id, actorEmail: l.who.actor.email, actorIp: l.who.custody.ip, action: "report_exported",
      resourceType: "case_report", resourceId: reportId, organizationId: l.kase.organizationId,
      metadata: { caseId: l.kase.id, format, revision: model.revision, fromWorking: model.fromWorking, masked: rules.length > 0, letterhead: letterhead?.name ?? null, sha256 } as never,
    },
  });

  return new NextResponse(new Uint8Array(file), {
    headers: {
      "Content-Type": EXPORT_FORMATS[format].type,
      "Content-Disposition": `attachment; filename="${exportFileName(out, format)}"`,
      "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
      // An exported HTML file opened from here must not run anything.
      ...(format === "html" ? { "Content-Security-Policy": "default-src 'none'; img-src data:; style-src 'unsafe-inline'; sandbox" } : {}),
      "X-Export-Sha256": sha256,
    },
  });
}
