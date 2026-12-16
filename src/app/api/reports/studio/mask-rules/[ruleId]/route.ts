/** DELETE /api/reports/studio/mask-rules/[ruleId] — exports already made keep their record of it. */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { evidenceActor, caseFor } from "@/lib/evidence/access";
import { canManageOrgRules } from "@/lib/report-studio/export-run";

export const dynamic = "force-dynamic";

type Params = { params: Promise<{ ruleId: string }> };

export async function DELETE(req: NextRequest, props: Params) {
  const { ruleId } = await props.params;
  const who = await evidenceActor(req, { write: true });
  if (who instanceof NextResponse) return who;
  const rule = await prisma.reportMaskRule.findUnique({ where: { id: ruleId } }).catch(() => null);
  if (!rule) return NextResponse.json({ error: "Rule not found" }, { status: 404 });
  if (rule.caseId) {
    const kase = await caseFor(who.actor, rule.caseId);
    if (kase instanceof NextResponse) return NextResponse.json({ error: "Rule not found" }, { status: 404 });
  } else {
    if (rule.organizationId && !who.actor.organizationIds.includes(rule.organizationId)) return NextResponse.json({ error: "Rule not found" }, { status: 404 });
    if (!canManageOrgRules(who.actor)) return NextResponse.json({ error: "Only organization admins manage organization-wide masking rules." }, { status: 403 });
  }
  await prisma.reportMaskRule.delete({ where: { id: ruleId } });
  await prisma.auditLog.create({
    data: {
      actorId: who.actor.id, actorEmail: who.actor.email, actorIp: who.custody.ip, action: "report_mask_rule_deleted",
      resourceType: "report_mask_rule", resourceId: ruleId, organizationId: rule.organizationId,
      metadata: { caseId: rule.caseId, kind: rule.kind, replace: rule.replace } as never,
    },
  });
  return NextResponse.json({ ok: true });
}
