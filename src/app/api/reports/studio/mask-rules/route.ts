/** Masking rules for report exports.
 *  GET  ?caseId=<id>  the case's rules and its organization's; without caseId, the organization's.
 *  POST { scope: "case" | "organization", caseId?, find, replace, kind: literal|regex, caseSensitive } */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { evidenceActor, caseFor } from "@/lib/evidence/access";
import { ruleProblem } from "@/lib/report-studio/mask";
import { canManageOrgRules, rulesForCase } from "@/lib/report-studio/export-run";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  const who = await evidenceActor(req);
  if (who instanceof NextResponse) return who;
  const caseId = req.nextUrl.searchParams.get("caseId");
  const canManageOrg = canManageOrgRules(who.actor);
  if (caseId) {
    const kase = await caseFor(who.actor, caseId);
    if (kase instanceof NextResponse) return kase;
    return NextResponse.json({ rules: await rulesForCase(kase), canManageOrg });
  }
  const orgIds = who.actor.organizationIds;
  const rows = await prisma.reportMaskRule.findMany({
    where: { caseId: null, OR: [{ organizationId: { in: orgIds } }, ...(orgIds.length ? [] : [{ organizationId: null }])] },
    orderBy: { createdAt: "asc" },
  });
  return NextResponse.json({ rules: rows.map((r) => ({ ...r, scope: "organization" })), canManageOrg });
}

export async function POST(req: NextRequest) {
  const who = await evidenceActor(req, { write: true });
  if (who instanceof NextResponse) return who;
  const b = await req.json().catch(() => ({}));
  const problem = ruleProblem(b);
  if (problem) return NextResponse.json({ error: problem }, { status: 400 });
  let caseId: string | null = null;
  let organizationId: string | null = who.actor.organizationIds[0] ?? null;
  if (b.scope === "case") {
    if (typeof b.caseId !== "string") return NextResponse.json({ error: "Which case?" }, { status: 400 });
    const kase = await caseFor(who.actor, b.caseId);
    if (kase instanceof NextResponse) return kase;
    caseId = kase.id; organizationId = kase.organizationId;
  } else if (b.scope === "organization") {
    if (!canManageOrgRules(who.actor)) return NextResponse.json({ error: "Only organization admins manage organization-wide masking rules." }, { status: 403 });
  } else return NextResponse.json({ error: "A rule is for a case or the whole organization." }, { status: 400 });

  const rule = await prisma.reportMaskRule.create({
    data: { caseId, organizationId, find: b.find, replace: b.replace, kind: b.kind, caseSensitive: b.caseSensitive === true, createdById: who.actor.id },
  });
  await prisma.auditLog.create({
    data: {
      actorId: who.actor.id, actorEmail: who.actor.email, actorIp: who.custody.ip, action: "report_mask_rule_created",
      resourceType: "report_mask_rule", resourceId: rule.id, organizationId,
      metadata: { caseId, kind: rule.kind, replace: rule.replace } as never,
    },
  });
  return NextResponse.json({ rule: { ...rule, scope: caseId ? "case" : "organization" } }, { status: 201 });
}
