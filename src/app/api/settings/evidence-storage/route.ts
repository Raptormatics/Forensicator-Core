/**
 * Settings > Evidence Storage (instance administrators).
 *   GET  — storage sources with their disk space and stored evidence, and every
 *          organization's quota and use.
 *   POST { name, path, organizationIds?, reserveGb?, acceptsNew? } — add a source
 *          (an existing directory the service user can write to, e.g. an attached drive).
 */
import { NextRequest, NextResponse } from "next/server";
import fs from "fs";
import { prisma } from "@/lib/db/prisma";
import { actorOr401, instanceAdminRequired } from "@/lib/auth/org-access";
import { isInstanceAdminActor } from "@/lib/auth/api-guard";
import { jsonSafe } from "@/lib/evidence/access";
import {
  DEFAULT_SOURCE_PATH, defaultQuotaBytes, ensureDefaultSource, quotaFor, sourceSpace, sweepExpiredEvidenceUploads, usageFor, validateSourcePath,
} from "@/lib/evidence/store";
import { parseSourceInput } from "@/lib/evidence/source-input";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  const actor = await actorOr401(req);
  if (actor instanceof NextResponse) return actor;
  if (!isInstanceAdminActor(actor)) return instanceAdminRequired();

  await ensureDefaultSource();
  await sweepExpiredEvidenceUploads();
  const [sources, orgs, blobsBySource, uploadsBySource] = await Promise.all([
    prisma.evidenceStorageSource.findMany({ orderBy: [{ isDefault: "desc" }, { createdAt: "asc" }] }),
    prisma.organization.findMany({ select: { id: true, name: true }, orderBy: { name: "asc" } }),
    prisma.evidenceBlob.groupBy({ by: ["sourceId"], _sum: { sizeBytes: true }, _count: true }),
    prisma.evidenceUpload.groupBy({ by: ["sourceId"], where: { status: "uploading" }, _count: true }),
  ]);
  const stored = new Map(blobsBySource.map((b) => [b.sourceId, { bytes: b._sum.sizeBytes ?? BigInt(0), files: b._count }]));
  const uploading = new Map(uploadsBySource.map((u) => [u.sourceId, u._count]));

  const sourceRows = await Promise.all(sources.map(async (s) => ({
    ...s,
    space: await sourceSpace(s),
    storedBytes: stored.get(s.id)?.bytes ?? BigInt(0),
    storedFiles: stored.get(s.id)?.files ?? 0,
    uploadsInProgress: uploading.get(s.id) ?? 0,
  })));

  const hasUnscoped = (await prisma.case.count({ where: { organizationId: null } })) > 0 || orgs.length === 0;
  const scopes = [...orgs.map((o) => ({ scope: o.id, name: o.name })), ...(hasUnscoped ? [{ scope: "none", name: orgs.length ? "Cases without an organization" : "This instance" }] : [])];
  const quotas = await Promise.all(scopes.map(async (s) => {
    const row = await prisma.evidenceQuota.findUnique({ where: { scope: s.scope } });
    return { ...s, quotaBytes: await quotaFor(s.scope), isDefault: !row, ...(await usageFor(s.scope)) };
  }));

  return NextResponse.json(jsonSafe({
    sources: sourceRows,
    organizations: orgs,
    quotas,
    defaultQuotaBytes: defaultQuotaBytes(),
    defaultSourcePath: DEFAULT_SOURCE_PATH,
  }));
}

export async function POST(req: NextRequest) {
  const actor = await actorOr401(req);
  if (actor instanceof NextResponse) return actor;
  if (!isInstanceAdminActor(actor)) return instanceAdminRequired();

  const body = await req.json().catch(() => ({}));
  const checked = validateSourcePath(body?.path);
  if (!checked.ok) return NextResponse.json({ error: checked.error }, { status: 400 });
  const input = await parseSourceInput(body, true);
  if ("error" in input) return NextResponse.json({ error: input.error }, { status: 400 });

  try {
    const st = await fs.promises.stat(checked.path);
    if (!st.isDirectory()) return NextResponse.json({ error: `${checked.path} is not a directory.` }, { status: 400 });
    await fs.promises.access(checked.path, fs.constants.W_OK);
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    return NextResponse.json({
      error: code === "ENOENT"
        ? `${checked.path} does not exist. Create it (and mount the drive there) on the Core server first.`
        : `The Forensicator service user can't write to ${checked.path}. On the server: chown it to the service user, or grant it write access.`,
    }, { status: 400 });
  }
  if (await prisma.evidenceStorageSource.findUnique({ where: { path: checked.path } })) {
    return NextResponse.json({ error: "That directory is already a storage source." }, { status: 409 });
  }
  const others = await prisma.evidenceStorageSource.findMany({ select: { path: true } });
  const nested = others.find((o) => checked.path.startsWith(o.path + "/") || o.path.startsWith(checked.path + "/"));
  if (nested) return NextResponse.json({ error: `${checked.path} overlaps the existing source ${nested.path}.` }, { status: 409 });

  const source = await prisma.evidenceStorageSource.create({
    data: { name: input.name!, path: checked.path, organizationIds: input.organizationIds ?? [], reserveBytes: input.reserveBytes ?? null, acceptsNew: input.acceptsNew ?? true },
  });
  await prisma.auditLog.create({
    data: { actorId: actor.id, actorEmail: actor.email, action: "create", resourceType: "evidence_storage_source", resourceId: source.id, severity: "info", metadata: { name: source.name, path: source.path } },
  }).catch(() => {});
  return NextResponse.json(jsonSafe({ source }), { status: 201 });
}
