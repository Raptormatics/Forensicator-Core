/** GET /api/reports/studio — Report Studio reports of every case the caller can access. */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { requireAuth, orgWhere } from "@/lib/auth/api-guard";
import { jsonSafe } from "@/lib/evidence/access";
import { templateById } from "@/lib/report-studio/templates";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  try {
    const actor = await requireAuth(req);
    const reports = await prisma.caseReport.findMany({
      where: orgWhere(actor), orderBy: { updatedAt: "desc" }, take: 500,
      select: { id: true, caseId: true, title: true, template: true, status: true, latestRevision: true, updatedAt: true, createdById: true },
    });
    const [cases, users] = await Promise.all([
      prisma.case.findMany({ where: { id: { in: [...new Set(reports.map((r) => r.caseId))] } }, select: { id: true, caseSeq: true, title: true, status: true, archivedAt: true } }),
      prisma.user.findMany({ where: { id: { in: [...new Set(reports.map((r) => r.createdById))] } }, select: { id: true, name: true, email: true } }),
    ]);
    const kase = new Map(cases.map((c) => [c.id, c]));
    const name = new Map(users.map((u) => [u.id, u.name || u.email]));
    return NextResponse.json(jsonSafe({
      reports: reports.filter((r) => kase.has(r.caseId)).map((r) => ({ ...r, case: kase.get(r.caseId), templateName: templateById(r.template)?.name ?? r.template, createdBy: name.get(r.createdById) ?? null })),
    }));
  } catch (err: unknown) {
    if (err && typeof err === "object" && "toResponse" in err) return (err as { toResponse(): Response }).toResponse();
    return NextResponse.json({ error: "server_error" }, { status: 500 });
  }
}
