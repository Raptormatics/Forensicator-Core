/**
 * POST /api/cases/[id]/evidence/from-location
 *   { locationId, paths: ["host01/disk.E01", "host01/exports"], mode: "link" | "copy", folderId?, expectedHash? }
 *
 * Adds files from an evidence location to the case's store. A selected folder brings every
 * file under it, keeping its folder structure under the target folder.
 *   link — the files stay where they are and are read in place (no space used, nothing
 *          counted against the quota). Each is hashed in the background.
 *   copy — each file is copied into the store and hashed in the background; counts
 *          against the quota from the start.
 * An expected hash applies only when exactly one file is selected.
 */
import { NextRequest, NextResponse } from "next/server";
import fs from "fs";
import path from "path";
import { prisma } from "@/lib/db/prisma";
import { evidenceActor, caseFor, folderFor, isClosed, jsonSafe } from "@/lib/evidence/access";
import { cleanRelPath, filesUnder, locationAllowed, LocationError, resolveInLocation } from "@/lib/evidence/locations";
import { detectKind, formatBytes, logCustody, normalizeExpectedHash, quotaProblem, scopeOf } from "@/lib/evidence/store";
import { ensureFolders, freeName, readHead } from "@/lib/evidence/finalize";
import { createEvidenceJob, jobSummary } from "@/lib/evidence/jobs";
import { withSessionLock } from "@/lib/shared/chunked-upload-state";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const MAX_FILES = 5000;

type Params = { params: Promise<{ id: string }> };

export async function POST(req: NextRequest, props: Params) {
  const { id } = await props.params;
  const who = await evidenceActor(req, { write: true });
  if (who instanceof NextResponse) return who;
  const kase = await caseFor(who.actor, id);
  if (kase instanceof NextResponse) return kase;
  if (isClosed(kase)) return NextResponse.json({ error: "This case is closed: reopen it to add evidence." }, { status: 403 });

  const body = await req.json().catch(() => ({}));
  const mode = body?.mode;
  if (mode !== "link" && mode !== "copy") return NextResponse.json({ error: "mode must be link or copy." }, { status: 400 });
  const loc = typeof body?.locationId === "string" ? await prisma.evidenceLocation.findUnique({ where: { id: body.locationId } }).catch(() => null) : null;
  if (!loc || !locationAllowed(loc, kase.organizationId)) return NextResponse.json({ error: "Evidence location not found" }, { status: 404 });
  const folderId = typeof body?.folderId === "string" && body.folderId ? body.folderId : null;
  const folder = await folderFor(kase.id, folderId);
  if (folder instanceof NextResponse) return folder;
  if (!Array.isArray(body?.paths) || body.paths.length === 0 || body.paths.length > 1000) return NextResponse.json({ error: "Select one or more files or folders." }, { status: 400 });

  // Every file to add, with the store folders it goes in (relative to the target folder).
  type Planned = { rel: string; size: bigint; dirs: string[]; name: string };
  const planned: Planned[] = [];
  try {
    for (const raw of body.paths) {
      const sel = cleanRelPath(raw);
      if (!sel) return NextResponse.json({ error: "Select files or folders inside the location, not the whole location." }, { status: 400 });
      const abs = await resolveInLocation(loc, sel);
      const isDir = (await fs.promises.stat(abs)).isDirectory();
      const root = await fs.promises.realpath(loc.rootPath);
      const selReal = path.relative(root, abs);
      const parent = path.posix.dirname(selReal.split(path.sep).join("/"));
      for (const f of await filesUnder(loc, sel, MAX_FILES - planned.length)) {
        const relPosix = f.rel.split(path.sep).join("/");
        const inside = isDir ? path.posix.relative(parent === "." ? "" : parent, relPosix) : path.posix.basename(relPosix);
        const parts = inside.split("/");
        planned.push({ rel: relPosix, size: f.size, dirs: parts.slice(0, -1), name: parts[parts.length - 1] });
        if (planned.length > MAX_FILES) return NextResponse.json({ error: `More than ${MAX_FILES} files selected.` }, { status: 400 });
      }
    }
  } catch (e) {
    if (e instanceof LocationError) return NextResponse.json({ error: e.message }, { status: e.status });
    throw e;
  }
  if (planned.length === 0) return NextResponse.json({ error: "The selection holds no files." }, { status: 400 });
  const expected = planned.length === 1 ? normalizeExpectedHash(body?.expectedHash) : null;
  if (expected === "invalid") return NextResponse.json({ error: "The expected hash must be an MD5, SHA-1 or SHA-256 in hex." }, { status: 400 });

  const actor = { ...who.custody, id: who.actor.id };
  const total = planned.reduce((a, p) => a + p.size, BigInt(0));

  if (mode === "copy") {
    const scope = scopeOf(kase.organizationId);
    // Serialized with uploads' quota checks for the organization.
    const result = await withSessionLock(`evidence-quota:${scope}`, async () => {
      const over = await quotaProblem(scope, total);
      if (over) return NextResponse.json({ error: over, code: "quota_exceeded" }, { status: 413 });
      const jobs = [];
      for (const p of planned) {
        const target = await ensureFolders(kase.id, folderId, p.dirs, who.actor.id);
        jobs.push(await createEvidenceJob({
          caseId: kase.id, organizationId: kase.organizationId, kind: "copy_from_location", totalBytes: p.size, actor,
          params: { locationId: loc.id, path: p.rel, folderId: target, name: p.name, expectedHash: expected },
          label: `Copy ${p.name} from ${loc.name}`,
        }));
      }
      return jobs;
    });
    if (result instanceof NextResponse) return result;
    return NextResponse.json(jsonSafe({ mode, files: planned.length, bytes: total, sizeText: formatBytes(total), jobs: result.map(jobSummary) }), { status: 202 });
  }

  const items = [];
  for (const p of planned) {
    const target = await ensureFolders(kase.id, folderId, p.dirs, who.actor.id);
    const abs = await resolveInLocation(loc, p.rel);
    const name = await freeName(kase.id, target, p.name);
    const item = await prisma.$transaction(async (tx) => {
      const created = await tx.evidenceItem.create({
        data: {
          caseId: kase.id, organizationId: kase.organizationId, folderId: target, name, kind: detectKind(p.name, await readHead(abs)),
          storage: "linked", locationId: loc.id, locationPath: p.rel, sizeBytes: p.size,
          hashStatus: "pending", expectedHash: expected, addedById: who.actor.id,
        },
      });
      await logCustody(tx, {
        itemId: created.id, caseId: kase.id, action: "added", actor,
        details: { via: "linked from evidence location", location: loc.name, locationPath: p.rel, sizeBytes: p.size.toString() },
      });
      return created;
    });
    await createEvidenceJob({ caseId: kase.id, organizationId: kase.organizationId, kind: "hash_linked", itemId: item.id, totalBytes: p.size, actor, params: {}, label: `Hash ${name}` });
    items.push(item);
  }
  return NextResponse.json(jsonSafe({ mode, files: items.length, bytes: total, sizeText: formatBytes(total), items }), { status: 201 });
}
