/**
 * Collection upload tokens of a case (see src/lib/auth/upload-token.ts).
 *   GET   the case's tokens (never the tokens themselves: only their hash is stored)
 *   POST  { label?, expiresInHours? (1-168, default 24), singleHost? (default true),
 *           hostname? (binds the token to that host now, rather than to its first upload) }
 *         -> the new token, returned once
 * Signed-in users and API keys only: an upload token cannot list or make tokens.
 */
export const runtime = "nodejs";

import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/db/prisma";
import { actorOr401, guardOrgAccess } from "@/lib/auth/org-access";
import { guardCaseOpen } from "@/lib/cases/case-lock";
import { newUploadToken, uploadTokenState, UPLOAD_TOKEN_MAX_HOURS } from "@/lib/auth/upload-token";

type Params = { params: Promise<{ id: string }> };

const createSchema = z.object({
  label: z.string().trim().max(100).optional(),
  expiresInHours: z.number().int().min(1).max(UPLOAD_TOKEN_MAX_HOURS).default(24),
  singleHost: z.boolean().default(true),
  hostname: z.string().trim().max(255).optional(),
});

const PUBLIC_FIELDS = {
  id: true, label: true, tokenPrefix: true, expiresAt: true, singleHost: true, boundHostname: true,
  revokedAt: true, lastUsedAt: true, lastUsedIp: true, useCount: true, createdAt: true, createdById: true,
} as const;

export async function GET(req: NextRequest, props: Params) {
  const { id } = await props.params;
  const actor = await actorOr401(req);
  if (actor instanceof NextResponse) return actor;
  const denied = await guardOrgAccess(actor, { caseId: id });
  if (denied) return denied;
  const tokens = await prisma.collectionUploadToken.findMany({ where: { caseId: id }, select: PUBLIC_FIELDS, orderBy: { createdAt: "desc" } });
  return NextResponse.json({ tokens: tokens.map((t) => ({ ...t, state: uploadTokenState(t) })) });
}

export async function POST(req: NextRequest, props: Params) {
  const { id } = await props.params;
  const actor = await actorOr401(req);
  if (actor instanceof NextResponse) return actor;
  const denied = await guardOrgAccess(actor, { caseId: id });
  if (denied) return denied;
  const kase = await prisma.case.findUnique({ where: { id }, select: { id: true, organizationId: true, archivedAt: true } });
  if (!kase) return NextResponse.json({ error: "Not found" }, { status: 404 });
  const locked = await guardCaseOpen({ caseId: id }, "creating upload tokens");
  if (locked) return locked;
  if (kase.archivedAt) return NextResponse.json({ error: "This case is archived." }, { status: 403 });

  const parsed = createSchema.safeParse(await req.json().catch(() => ({})));
  if (!parsed.success) return NextResponse.json({ error: "invalid_body", issues: parsed.error.flatten() }, { status: 400 });
  const body = parsed.data;
  const hostname = body.hostname || null;
  if (hostname && !body.singleHost) {
    return NextResponse.json({ error: "A token bound to a host is a single-host token: leave singleHost true." }, { status: 400 });
  }

  const { raw, hash, prefix } = newUploadToken();
  const token = await prisma.collectionUploadToken.create({
    data: {
      label: body.label || "Collector upload",
      tokenHash: hash,
      tokenPrefix: prefix,
      caseId: kase.id,
      organizationId: kase.organizationId,
      createdById: actor.id,
      expiresAt: new Date(Date.now() + body.expiresInHours * 3600_000),
      singleHost: body.singleHost,
      boundHostname: hostname,
    },
    select: PUBLIC_FIELDS,
  });

  await prisma.auditLog.create({
    data: {
      actorId: actor.id, actorEmail: actor.email,
      actorIp: req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ?? null,
      action: "upload_token_created", resourceType: "upload_token", resourceId: token.id,
      organizationId: kase.organizationId, severity: "warning",
      metadata: { caseId: kase.id, tokenPrefix: prefix, expiresAt: token.expiresAt.toISOString(), singleHost: body.singleHost, boundHostname: hostname },
    },
  });

  // The token itself, this once: only its hash is kept.
  return NextResponse.json({ token: { ...token, state: "active" }, rawToken: raw }, { status: 201 });
}
