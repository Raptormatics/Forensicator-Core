/**
 * POST /api/evidence/items/[itemId]/image/collect { volume, path, stream?, isFolder }
 * Copies a file (or an NTFS alternate data stream, or a folder with everything under it, up
 * to 20,000 files) out of the disk image into the case's store, under
 * "Collected from <image>/<volume>/<path>". Runs in the background; each file is hashed,
 * records the image, volume and path it came from, and counts against the quota.
 * Refused on closed cases.
 */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { isClosed, jsonSafe } from "@/lib/evidence/access";
import { imageInfo, imageRequestFor, runImageRead } from "@/lib/evidence/image";
import { imageErrorResponse, imagePathParam, loadImageItem, volumeParam } from "@/lib/evidence/image-route";
import { notHashedYet } from "@/lib/evidence/item-file";
import { createEvidenceJob, jobSummary } from "@/lib/evidence/jobs";
import { quotaProblem, scopeOf } from "@/lib/evidence/store";
import { withSessionLock } from "@/lib/shared/chunked-upload-state";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ itemId: string }> };
type Volume = { id: string; label?: string | null; fs?: string | null; apfsVolumes?: { id: string; name: string }[] };

export async function POST(req: NextRequest, props: Params) {
  const { itemId } = await props.params;
  const l = await loadImageItem(req, itemId, { write: true });
  if (l instanceof NextResponse) return l;
  if (isClosed(l.kase)) return NextResponse.json({ error: "This case is closed: reopen it to collect files." }, { status: 403 });
  const pending = notHashedYet(l.item);
  if (pending) return NextResponse.json({ error: pending }, { status: 409 });
  const body = await req.json().catch(() => ({}));
  const volume = volumeParam(typeof body?.volume === "string" ? body.volume : null);
  const path = imagePathParam(typeof body?.path === "string" ? body.path : null);
  const stream = typeof body?.stream === "string" && body.stream ? body.stream.slice(0, 255) : null;
  if (!volume || !path) return NextResponse.json({ error: "Invalid volume or path." }, { status: 400 });

  try {
    const info = await imageInfo(l.item);
    const vols = (info.volumes ?? []) as Volume[];
    const base = vols.find((v) => v.id === volume.split(".")[0]);
    const apfs = base?.apfsVolumes?.find((v) => v.id === volume);
    const volumeLabel = `${volume}${apfs?.name ? ` ${apfs.name}` : base?.label ? ` ${base.label}` : ""}${base?.fs ? ` (${base.fs})` : ""}`;
    const st = await runImageRead({ cmd: "stat", image: await imageRequestFor(l.item), volume, path }, { timeoutMs: 60_000 }) as { entry: { type: string; size: number; ntfs?: { streams: { name: string; size: number }[] } } };
    const isFolder = st.entry.type === "dir" && !stream;
    if (st.entry.type === "link") return NextResponse.json({ error: "That is a symbolic link; collect what it points to instead." }, { status: 400 });
    if (path === "/" ) return NextResponse.json({ error: "Collect a folder or file, not the whole volume." }, { status: 400 });
    const size = BigInt(stream ? st.entry.ntfs?.streams.find((s) => s.name === stream)?.size ?? 0 : isFolder ? 0 : st.entry.size);

    const scope = scopeOf(l.kase.organizationId);
    const result = await withSessionLock(`evidence-quota:${scope}`, async () => {
      const over = await quotaProblem(scope, size);
      if (over) return NextResponse.json({ error: over, code: "quota_exceeded" }, { status: 413 });
      return createEvidenceJob({
        caseId: l.kase.id, organizationId: l.kase.organizationId, kind: "collect", itemId: l.item.id, totalBytes: size,
        actor: { ...l.who.custody, id: l.who.actor.id },
        params: { volume, volumeLabel, path, stream, isFolder },
        label: `Collect ${path}${stream ? `:${stream}` : ""}${isFolder ? " (folder)" : ""} from ${l.item.name}`,
      });
    });
    if (result instanceof NextResponse) return result;
    return NextResponse.json(jsonSafe({ job: jobSummary(result) }), { status: 202 });
  } catch (e) {
    return imageErrorResponse(e);
  }
}
