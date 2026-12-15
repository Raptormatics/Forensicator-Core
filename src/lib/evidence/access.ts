/**
 * Loading a case, folder, item or upload for an Evidence Store route, with the actor's
 * organization access checked. Another organization's records are reported as not found.
 */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { actorOr401, canAccessOrg } from "@/lib/auth/org-access";
import type { AuthActor } from "@/lib/auth/api-guard";
import { CLOSED_STATUS } from "@/lib/cases/case-lock";
import { requestIp, type CustodyActor } from "./store";

export type EvidenceCase = { id: string; caseSeq: number; title: string; status: string; organizationId: string | null };

const notFound = (what: string) => NextResponse.json({ error: `${what} not found` }, { status: 404 });

/** Enterprise roles that may look but not change (Core actors have no role). */
const READ_ONLY_ROLES = new Set(["read_only", "auditor"]);

/** The caller, for an Evidence Store route. With `write`, Enterprise's read-only roles are
 *  refused: adding, moving, renaming and deleting evidence is analyst work. */
export async function evidenceActor(req: NextRequest, opts: { write?: boolean } = {}): Promise<{ actor: AuthActor; custody: CustodyActor } | NextResponse> {
  const actor = await actorOr401(req);
  if (actor instanceof NextResponse) return actor;
  const role = (actor as { role?: string }).role;
  if (opts.write && role && READ_ONLY_ROLES.has(role)) {
    return NextResponse.json({ error: "Your role can view evidence but not add, change or delete it." }, { status: 403 });
  }
  return { actor, custody: { id: actor.id, email: actor.email, ip: requestIp(req.headers) } };
}

export async function caseFor(actor: AuthActor, caseId: string): Promise<EvidenceCase | NextResponse> {
  const kase = await prisma.case.findUnique({
    where: { id: caseId },
    select: { id: true, caseSeq: true, title: true, status: true, organizationId: true },
  }).catch(() => null);
  if (!kase || !canAccessOrg(actor, kase.organizationId)) return notFound("Case");
  return kase;
}

export function isClosed(kase: EvidenceCase): boolean {
  return kase.status === CLOSED_STATUS;
}

export async function itemFor(actor: AuthActor, itemId: string) {
  const item = await prisma.evidenceItem.findUnique({ where: { id: itemId }, include: { blob: { include: { source: true } }, location: true } }).catch(() => null);
  if (!item) return notFound("Evidence item");
  const kase = await caseFor(actor, item.caseId);
  if (kase instanceof NextResponse) return kase;
  return { item, kase };
}

export async function folderFor(caseId: string, folderId: string | null | undefined) {
  if (!folderId) return null;
  const folder = await prisma.evidenceFolder.findUnique({ where: { id: folderId } }).catch(() => null);
  if (!folder || folder.caseId !== caseId) return notFound("Folder");
  return folder;
}

/** Root → folder, for breadcrumbs. */
export async function folderTrail(folderId: string | null): Promise<{ id: string; name: string }[]> {
  const trail: { id: string; name: string }[] = [];
  let id = folderId;
  for (let depth = 0; id && depth < 64; depth++) {
    const f = await prisma.evidenceFolder.findUnique({ where: { id }, select: { id: true, name: true, parentId: true } });
    if (!f) break;
    trail.unshift({ id: f.id, name: f.name });
    id = f.parentId;
  }
  return trail;
}

/** JSON-safe copy (BigInt → string). */
export function jsonSafe<T>(value: T): unknown {
  return JSON.parse(JSON.stringify(value, (_k, v) => (typeof v === "bigint" ? v.toString() : v)));
}
