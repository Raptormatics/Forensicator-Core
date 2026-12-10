/**
 * Collection upload tokens ("fut_..."): what a collector on a possibly compromised host holds
 * instead of an API key. One token lets its holder add investigations and Host Artifacts
 * uploads to ONE case, for a limited time, and (by default) for one host; it reads nothing
 * and is refused by every other route.
 *
 * Only the upload routes call requireUploadAuth(); everywhere else requireAuth() looks
 * Bearer keys up among API keys, where a "fut_" token never matches, so it gets a 401.
 *
 * This file is shared by Core and Enterprise. The Enterprise overlay replaces api-guard.ts
 * with a version whose AuthActor has a `role` and whose requireAuth() checks the license;
 * both are handled below without importing anything that only one edition has.
 */
import { createHash, randomBytes } from "crypto";
import type { NextRequest } from "next/server";
import { prisma } from "@/lib/db/prisma";
import * as guard from "@/lib/auth/api-guard";
import { AuthError, type AuthActor } from "@/lib/auth/api-guard";
import type { CollectionUploadToken } from "@prisma/client";

export const UPLOAD_TOKEN_PREFIX = "fut_";
/** Longest a token may live; the default is 24 hours. */
export const UPLOAD_TOKEN_MAX_HOURS = 24 * 7;

export function hashUploadToken(raw: string): string {
  return createHash("sha256").update(raw, "utf8").digest("hex");
}

export function newUploadToken(): { raw: string; hash: string; prefix: string } {
  const raw = UPLOAD_TOKEN_PREFIX + randomBytes(32).toString("base64url");
  return { raw, hash: hashUploadToken(raw), prefix: raw.slice(0, UPLOAD_TOKEN_PREFIX.length + 6) };
}

export function isUploadToken(request: NextRequest): boolean {
  return (request.headers.get("authorization") ?? "").startsWith(`Bearer ${UPLOAD_TOKEN_PREFIX}`);
}

/** active | expired | revoked, as the case page shows it. */
export function uploadTokenState(t: Pick<CollectionUploadToken, "revokedAt" | "expiresAt">): "active" | "expired" | "revoked" {
  if (t.revokedAt) return "revoked";
  return t.expiresAt.getTime() <= Date.now() ? "expired" : "active";
}

export type UploadAuth = { actor: AuthActor; token: CollectionUploadToken | null };

/**
 * The caller of an upload route: an upload token, or a signed-in user / API key exactly as
 * requireAuth() resolves them. Throws AuthError.
 */
export async function requireUploadAuth(request: NextRequest): Promise<UploadAuth> {
  if (!isUploadToken(request)) return { actor: await guard.requireAuth(request), token: null };

  const raw = (request.headers.get("authorization") ?? "").slice("Bearer ".length).trim();
  const token = await prisma.collectionUploadToken.findUnique({ where: { tokenHash: hashUploadToken(raw) } });
  // One message for unknown, revoked and expired tokens: a caller learns nothing either way.
  if (!token || uploadTokenState(token) !== "active") throw new AuthError("Invalid, expired or revoked upload token");

  const kase = await prisma.case.findUnique({ where: { id: token.caseId }, select: { archivedAt: true } });
  if (!kase || kase.archivedAt) throw new AuthError("Invalid, expired or revoked upload token");

  const user = await prisma.user.findUnique({
    where: { id: token.createdById },
    include: { orgMemberships: { select: { organizationId: true } } },
  });
  if (!user || !user.isActive) throw new AuthError("Invalid, expired or revoked upload token");

  // Enterprise: the license check its requireAuth() makes for every other caller.
  const assertLicensed = (guard as unknown as { assertLicensed?: () => Promise<void> }).assertLicensed;
  if (assertLicensed) await assertLicensed();

  // The token acts as the user who made it, limited to its case by the upload routes. The
  // Enterprise AuthActor also carries the user's role.
  const actor = {
    id: user.id,
    email: user.email,
    name: user.name,
    organizationIds: user.orgMemberships.map((m) => m.organizationId),
    role: (user as unknown as { role?: string }).role,
  } as unknown as AuthActor;
  return { actor, token };
}

/** A token may only upload into its own case. */
export function assertTokenCase(auth: UploadAuth, caseId: string): void {
  if (auth.token && auth.token.caseId !== caseId) {
    throw new AuthError("This upload token is for another case", 403);
  }
}

/**
 * A single-host token is bound to the hostname of its first upload; any other host is refused.
 * The bind is atomic, so two hosts racing with one token cannot both win.
 */
export async function bindTokenHost(auth: UploadAuth, hostname: string | null | undefined): Promise<void> {
  const t = auth.token;
  if (!t || !t.singleHost) return;
  const host = (hostname ?? "").trim();
  if (!host) throw new AuthError("Uploads with this token must name their host", 400);
  if (!t.boundHostname) {
    await prisma.collectionUploadToken.updateMany({ where: { id: t.id, boundHostname: null }, data: { boundHostname: host } });
    const fresh = await prisma.collectionUploadToken.findUnique({ where: { id: t.id }, select: { boundHostname: true } });
    t.boundHostname = fresh?.boundHostname ?? host;
  }
  if (t.boundHostname!.toLowerCase() !== host.toLowerCase()) {
    await auditTokenEvent(auth, null, "upload_token_refused", { reason: "other_host", hostname: host, boundHostname: t.boundHostname }, "denied", "warning");
    throw new AuthError(`This upload token is bound to host ${t.boundHostname}`, 403);
  }
}

/** Counts a successful upload made with the token, and writes it to the audit log. */
export async function recordTokenUse(
  auth: UploadAuth,
  request: NextRequest,
  what: string,
  details: Record<string, unknown> = {},
): Promise<void> {
  const t = auth.token;
  if (!t) return;
  const ip = clientIp(request);
  await prisma.collectionUploadToken
    .update({ where: { id: t.id }, data: { useCount: { increment: 1 }, lastUsedAt: new Date(), lastUsedIp: ip } })
    .catch(() => {});
  await auditTokenEvent(auth, request, "upload_token_used", { upload: what, ...details });
}

async function auditTokenEvent(
  auth: UploadAuth,
  request: NextRequest | null,
  action: string,
  metadata: Record<string, unknown>,
  result = "success",
  severity = "info",
): Promise<void> {
  const t = auth.token!;
  await prisma.auditLog
    .create({
      data: {
        actorId: auth.actor.id,
        actorEmail: auth.actor.email,
        actorIp: request ? clientIp(request) : null,
        userAgent: request?.headers.get("user-agent") ?? null,
        action,
        resourceType: "upload_token",
        resourceId: t.id,
        organizationId: t.organizationId,
        metadata: { tokenPrefix: t.tokenPrefix, caseId: t.caseId, ...metadata } as object,
        result,
        severity,
      },
    })
    .catch((e) => console.warn("[upload-token] audit log write failed:", e instanceof Error ? e.message : e));
}

function clientIp(request: NextRequest): string | null {
  return request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ?? request.headers.get("x-real-ip") ?? null;
}

/**
 * Staged (chunk-uploaded) files belong to whoever started them: a token's staged files can
 * only be continued and consumed with that token, and a user's only without one.
 */
export function ownsStagedFile(auth: UploadAuth, staged: { uploadedById: string; uploadTokenId: string | null }): boolean {
  return staged.uploadedById === auth.actor.id && (staged.uploadTokenId ?? null) === (auth.token?.id ?? null);
}
