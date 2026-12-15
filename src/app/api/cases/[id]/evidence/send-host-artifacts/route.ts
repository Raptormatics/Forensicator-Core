/**
 * POST /api/cases/[id]/evidence/send-host-artifacts { folderId, hostname?, notes? }
 * Sends a store folder holding collector output (WindowsArtifacts, LinuxArtifacts or
 * MacArtifacts, at any depth) to Host Artifacts as one collection; its Linux/macOS logs go
 * to Log Analysis, as from the Host Artifacts upload page (src/lib/evidence/send.ts).
 */
import { NextRequest, NextResponse } from "next/server";
import { evidenceActor, caseFor, folderFor } from "@/lib/evidence/access";
import { guardCaseOpen } from "@/lib/cases/case-lock";
import { sendFolderToHostArtifacts } from "@/lib/evidence/send";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ id: string }> };

export async function POST(req: NextRequest, props: Params) {
  const { id } = await props.params;
  const who = await evidenceActor(req, { write: true });
  if (who instanceof NextResponse) return who;
  const kase = await caseFor(who.actor, id);
  if (kase instanceof NextResponse) return kase;
  const closed = await guardCaseOpen({ caseId: kase.id }, "sending evidence to an analysis");
  if (closed) return closed;

  const body = await req.json().catch(() => ({}));
  const folderId = typeof body?.folderId === "string" && body.folderId ? body.folderId : null;
  const folder = await folderFor(kase.id, folderId);
  if (folder instanceof NextResponse) return folder;
  const hostname = typeof body?.hostname === "string" && body.hostname.trim() ? body.hostname.trim().slice(0, 255) : null;
  const notes = typeof body?.notes === "string" && body.notes.trim() ? body.notes.trim().slice(0, 2000) : null;

  try {
    const result = await sendFolderToHostArtifacts(kase, folder, { ...who.custody, id: who.actor.id }, { hostname, notes });
    if (!result.ok) return NextResponse.json({ error: result.error }, { status: result.status });
    return NextResponse.json(result, { status: 201 });
  } catch (e) {
    console.error("[evidence/send-host-artifacts]", e);
    return NextResponse.json({ error: `Could not send the folder: ${(e as Error).message}` }, { status: 500 });
  }
}
