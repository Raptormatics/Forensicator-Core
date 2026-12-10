/** DELETE: revokes a collection upload token at once (the row stays, for the record). */
export const runtime = "nodejs";

import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { actorOr401, guardOrgAccess } from "@/lib/auth/org-access";

type Params = { params: Promise<{ id: string; tokenId: string }> };

export async function DELETE(req: NextRequest, props: Params) {
  const { id, tokenId } = await props.params;
  const actor = await actorOr401(req);
  if (actor instanceof NextResponse) return actor;
  const denied = await guardOrgAccess(actor, { caseId: id });
  if (denied) return denied;
  const token = await prisma.collectionUploadToken.findFirst({ where: { id: tokenId, caseId: id } });
  if (!token) return NextResponse.json({ error: "Not found" }, { status: 404 });
  if (!token.revokedAt) {
    await prisma.collectionUploadToken.update({ where: { id: token.id }, data: { revokedAt: new Date(), revokedById: actor.id } });
    await prisma.auditLog.create({
      data: {
        actorId: actor.id, actorEmail: actor.email,
        actorIp: req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ?? null,
        action: "upload_token_revoked", resourceType: "upload_token", resourceId: token.id,
        organizationId: token.organizationId, severity: "warning",
        metadata: { caseId: id, tokenPrefix: token.tokenPrefix },
      },
    });
  }
  return NextResponse.json({ ok: true });
}
