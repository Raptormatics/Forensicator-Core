/**
 * POST /api/evidence/items/[itemId]/image/analyse { volume, includeShadowHives?, hostname? }
 * Analyse image: copies the Windows artifacts the collector would collect (registry hives,
 * Prefetch, LNK, Jump Lists, $MFT, $UsnJrnl:$J, SRUM, event logs, …) out of a Windows
 * volume of the image into the case's store, under "Analysed from <image> …", then sends
 * them to Host Artifacts as one collection and each event log to Log Analysis. With
 * includeShadowHives, the machine hives of every shadow copy of that volume go in too, as
 * historical hives. Runs in the background and counts against the quota. Refused on
 * closed cases.
 */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { isClosed, jsonSafe } from "@/lib/evidence/access";
import { imageInfo } from "@/lib/evidence/image";
import { imageErrorResponse, loadImageItem, volumeParam } from "@/lib/evidence/image-route";
import { notHashedYet } from "@/lib/evidence/item-file";
import { createEvidenceJob, jobSummary } from "@/lib/evidence/jobs";
import { quotaProblem, scopeOf } from "@/lib/evidence/store";
import { withSessionLock } from "@/lib/shared/chunked-upload-state";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ itemId: string }> };
type Volume = { id: string; label?: string | null; fs?: string | null; windows?: boolean; shadowCopies?: { id: string }[] };

export async function POST(req: NextRequest, props: Params) {
  const { itemId } = await props.params;
  const l = await loadImageItem(req, itemId, { write: true });
  if (l instanceof NextResponse) return l;
  if (isClosed(l.kase)) return NextResponse.json({ error: "This case is closed: reopen it to analyse images." }, { status: 403 });
  const pending = notHashedYet(l.item);
  if (pending) return NextResponse.json({ error: pending }, { status: 409 });
  const body = await req.json().catch(() => ({}));
  const volume = volumeParam(typeof body?.volume === "string" ? body.volume : null);
  if (!volume) return NextResponse.json({ error: "Choose the volume to analyse." }, { status: 400 });
  const hostname = typeof body?.hostname === "string" && body.hostname.trim() ? body.hostname.trim().slice(0, 255) : null;

  try {
    const info = await imageInfo(l.item);
    const base = (info.volumes as Volume[]).find((v) => v.id === volume.split(".")[0]);
    const isShadow = volume.includes(".s");
    if (!base || (isShadow && !base.shadowCopies?.some((s) => s.id === volume))) return NextResponse.json({ error: `No volume ${volume} in this image.` }, { status: 400 });
    if (base.fs !== "ntfs" || (!isShadow && !base.windows)) {
      return NextResponse.json({ error: "Analyse image reads Windows installations: this volume has no \\Windows\\System32\\config\\SYSTEM. Linux and macOS volumes are not supported yet; use the disk explorer to collect files from them." }, { status: 400 });
    }
    const running = await prisma.evidenceJob.findFirst({ where: { itemId: l.item.id, kind: "analyse_image", status: { in: ["queued", "running"] } } });
    if (running) return NextResponse.json({ error: "This image is already being analysed.", job: jsonSafe(jobSummary(running)) }, { status: 409 });

    const stamp = new Date().toISOString().slice(0, 16).replace("T", " ").replace(":", "");
    const volumeLabel = `${volume}${base.label ? ` ${base.label}` : ""}`;
    const scope = scopeOf(l.kase.organizationId);
    const result = await withSessionLock(`evidence-quota:${scope}`, async () => {
      const over = await quotaProblem(scope, BigInt(0));
      if (over) return NextResponse.json({ error: over, code: "quota_exceeded" }, { status: 413 });
      return createEvidenceJob({
        caseId: l.kase.id, organizationId: l.kase.organizationId, kind: "analyse_image", itemId: l.item.id,
        actor: { ...l.who.custody, id: l.who.actor.id },
        params: {
          volume, volumeLabel, hostname, includeShadowHives: !isShadow && body?.includeShadowHives === true,
          folderName: `Analysed from ${l.item.name} (${volumeLabel}) ${stamp} UTC`.replace(/[\/\\]/g, "_"),
        },
        label: `Analyse ${l.item.name} (${volumeLabel})`,
      });
    });
    if (result instanceof NextResponse) return result;
    return NextResponse.json(jsonSafe({ job: jobSummary(result) }), { status: 202 });
  } catch (e) {
    return imageErrorResponse(e);
  }
}
