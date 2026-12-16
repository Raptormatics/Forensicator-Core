/**
 * GET  /api/cases/[id]/reports — the case's Report Studio reports.
 * POST /api/cases/[id]/reports { template, title?, language? } — start a report: its first
 *      draft is built from the case's data by the template, with what it included and why.
 */
import { NextRequest, NextResponse } from "next/server";
import type { Prisma } from "@prisma/client";
import { prisma } from "@/lib/db/prisma";
import { evidenceActor, caseFor, isClosed, jsonSafe } from "@/lib/evidence/access";
import { loadCaseData } from "@/lib/report-studio/case-data";
import { templateById } from "@/lib/report-studio/templates";
import { langOf } from "@/lib/report-studio/i18n";
import { headingsOf } from "@/lib/report-studio/doc";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ id: string }> };

export async function GET(req: NextRequest, props: Params) {
  const { id } = await props.params;
  const who = await evidenceActor(req);
  if (who instanceof NextResponse) return who;
  const kase = await caseFor(who.actor, id);
  if (kase instanceof NextResponse) return kase;
  const reports = await prisma.caseReport.findMany({
    where: { caseId: kase.id }, orderBy: { updatedAt: "desc" },
    select: { id: true, title: true, template: true, language: true, status: true, latestRevision: true, finalRevision: true, createdAt: true, updatedAt: true, createdById: true, workingAt: true },
  });
  const users = await prisma.user.findMany({ where: { id: { in: [...new Set(reports.map((r) => r.createdById))] } }, select: { id: true, name: true, email: true } });
  const name = new Map(users.map((u) => [u.id, u.name || u.email]));
  return NextResponse.json(jsonSafe({ reports: reports.map((r) => ({ ...r, createdBy: name.get(r.createdById) ?? null })), closed: isClosed(kase) }));
}

export async function POST(req: NextRequest, props: Params) {
  const { id } = await props.params;
  const who = await evidenceActor(req, { write: true });
  if (who instanceof NextResponse) return who;
  const kase = await caseFor(who.actor, id);
  if (kase instanceof NextResponse) return kase;
  if (isClosed(kase)) return NextResponse.json({ error: "This case is closed: reopen it to start a report." }, { status: 403 });
  const body = await req.json().catch(() => ({}));
  const template = templateById(typeof body?.template === "string" ? body.template : "");
  if (!template) return NextResponse.json({ error: "Choose a template." }, { status: 400 });
  const language = langOf(body?.language);
  const author = (await prisma.user.findUnique({ where: { id: who.actor.id }, select: { name: true, email: true } }));
  const data = await loadCaseData(kase.id);
  const built = template.build(data, { author: author?.name || author?.email || "", lang: language });
  // Default title: the draft's own heading, in its language ("Rapport d'incident : …").
  const h1 = template.id === "blank" ? null : headingsOf(built.doc).find((h) => h.level === 1)?.text;
  const title = typeof body?.title === "string" && body.title.trim() ? body.title.trim().slice(0, 200) : (h1 || `${template.name}: ${kase.title}`).slice(0, 200);
  const report = await prisma.$transaction(async (tx) => {
    const r = await tx.caseReport.create({
      data: { caseId: kase.id, organizationId: kase.organizationId, title, template: template.id, language, latestRevision: 1, scope: (built.scope ?? undefined) as Prisma.InputJsonValue | undefined, createdById: who.actor.id },
    });
    await tx.caseReportRevision.create({ data: { reportId: r.id, number: 1, content: built.doc as unknown as Prisma.InputJsonValue, comment: `First draft from the ${template.name} template`, createdById: who.actor.id } });
    return r;
  });
  return NextResponse.json(jsonSafe({ report, scope: built.scope }), { status: 201 });
}
