/**
 * GET  /api/cases/[id]/evidence/folders — every folder of the case as full paths (move picker).
 * POST /api/cases/[id]/evidence/folders { name, parentId? } — create a folder.
 */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { evidenceActor, caseFor, folderFor } from "@/lib/evidence/access";
import { guardCaseOpen } from "@/lib/cases/case-lock";
import { cleanName } from "@/lib/evidence/store";
import { withSessionLock } from "@/lib/shared/chunked-upload-state";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ id: string }> };

export async function GET(req: NextRequest, props: Params) {
  const { id } = await props.params;
  const who = await evidenceActor(req);
  if (who instanceof NextResponse) return who;
  const kase = await caseFor(who.actor, id);
  if (kase instanceof NextResponse) return kase;
  const rows = await prisma.evidenceFolder.findMany({ where: { caseId: kase.id }, select: { id: true, name: true, parentId: true } });
  const byId = new Map(rows.map((r) => [r.id, r]));
  const pathOf = (r: { id: string; name: string; parentId: string | null }): string => {
    const parts: string[] = [];
    for (let cur: typeof r | undefined = r, d = 0; cur && d < 64; cur = cur.parentId ? byId.get(cur.parentId) : undefined, d++) parts.unshift(cur.name);
    return "/" + parts.join("/");
  };
  const folders = rows.map((r) => ({ id: r.id, parentId: r.parentId, path: pathOf(r) })).sort((a, b) => a.path.localeCompare(b.path));
  return NextResponse.json({ folders });
}

export async function POST(req: NextRequest, props: Params) {
  const { id } = await props.params;
  const who = await evidenceActor(req, { write: true });
  if (who instanceof NextResponse) return who;
  const kase = await caseFor(who.actor, id);
  if (kase instanceof NextResponse) return kase;
  const closed = await guardCaseOpen({ caseId: kase.id }, "adding evidence folders");
  if (closed) return closed;

  const body = await req.json().catch(() => ({}));
  const name = cleanName(body?.name);
  if (!name) return NextResponse.json({ error: "Enter a folder name without / or \\ (up to 255 characters)." }, { status: 400 });
  const parentId = typeof body?.parentId === "string" && body.parentId ? body.parentId : null;
  const parent = await folderFor(kase.id, parentId);
  if (parent instanceof NextResponse) return parent;

  return withSessionLock(`evidence-folders:${kase.id}`, async () => {
    const clash = await prisma.evidenceFolder.findFirst({ where: { caseId: kase.id, parentId, name } });
    if (clash) return NextResponse.json({ error: `A folder named "${name}" already exists here.` }, { status: 409 });
    const folder = await prisma.evidenceFolder.create({ data: { caseId: kase.id, parentId, name, createdById: who.actor.id } });
    return NextResponse.json({ folder }, { status: 201 });
  });
}
