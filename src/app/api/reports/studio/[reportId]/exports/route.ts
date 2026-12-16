/** GET /api/reports/studio/[reportId]/exports — every export of the report: format, revision,
 *  masking, letterhead, SHA-256, who and when. */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { loadReport } from "@/lib/report-studio/access";

export const dynamic = "force-dynamic";

type Params = { params: Promise<{ reportId: string }> };

export async function GET(req: NextRequest, props: Params) {
  const { reportId } = await props.params;
  const l = await loadReport(req, reportId);
  if (l instanceof NextResponse) return l;
  const rows = await prisma.caseReportExport.findMany({ where: { reportId }, orderBy: { createdAt: "desc" }, take: 200 });
  const users = await prisma.user.findMany({ where: { id: { in: [...new Set(rows.map((r) => r.createdById))] } }, select: { id: true, name: true, email: true } });
  const name = new Map(users.map((u) => [u.id, u.name || u.email]));
  return NextResponse.json({
    exports: rows.map((r) => {
      const masked = r.masked as { rules?: { find: string; replace: string }[]; counts?: Record<string, number> } | null;
      return {
        id: r.id, format: r.format, revision: r.revision, fromWorking: r.fromWorking, sha256: r.sha256, sizeBytes: r.sizeBytes,
        createdAt: r.createdAt, createdBy: name.get(r.createdById) ?? null, letterhead: !!r.letterheadId,
        masked: masked ? { rules: masked.rules?.length ?? 0, replacements: Object.values(masked.counts ?? {}).reduce((a, b) => a + b, 0) } : null,
      };
    }),
  });
}
