/**
 * PUT /api/settings/evidence-storage/quotas { scope, quotaGb } — set an organization's evidence
 * quota. scope = organization id, or "none" (cases without an organization). quotaGb: a number
 * of GB, null for unlimited, or "default" to go back to the default. A quota below what is
 * already stored is allowed: nothing is deleted, new evidence is refused until there is room.
 */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { actorOr401, instanceAdminRequired } from "@/lib/auth/org-access";
import { isInstanceAdminActor } from "@/lib/auth/api-guard";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function PUT(req: NextRequest) {
  const actor = await actorOr401(req);
  if (actor instanceof NextResponse) return actor;
  if (!isInstanceAdminActor(actor)) return instanceAdminRequired();

  const body = await req.json().catch(() => ({}));
  const scope = typeof body?.scope === "string" ? body.scope : "";
  if (scope !== "none" && !(await prisma.organization.findUnique({ where: { id: scope } }).catch(() => null))) {
    return NextResponse.json({ error: "Unknown organization." }, { status: 400 });
  }
  if (body?.quotaGb === "default") {
    await prisma.evidenceQuota.deleteMany({ where: { scope } });
  } else {
    let quotaBytes: bigint | null = null;
    if (body?.quotaGb !== null) {
      const gb = Number(body?.quotaGb);
      if (!Number.isFinite(gb) || gb < 0 || gb > 1_000_000_000) return NextResponse.json({ error: "Enter the quota in GB, or leave it empty for unlimited." }, { status: 400 });
      quotaBytes = BigInt(Math.round(gb * 1024 ** 3));
    }
    await prisma.evidenceQuota.upsert({
      where: { scope },
      create: { scope, quotaBytes, updatedById: actor.id },
      update: { quotaBytes, updatedById: actor.id },
    });
  }
  await prisma.auditLog.create({
    data: { actorId: actor.id, actorEmail: actor.email, action: "update", resourceType: "evidence_quota", resourceId: scope, severity: "info", metadata: { quotaGb: body?.quotaGb ?? null } },
  }).catch(() => {});
  return NextResponse.json({ ok: true });
}
