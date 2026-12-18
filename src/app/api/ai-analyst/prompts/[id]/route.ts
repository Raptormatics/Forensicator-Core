/** PUT    /api/ai-analyst/prompts/[id] { title, prompt, sources } — changes one of the caller's prompts.
 *  DELETE /api/ai-analyst/prompts/[id] — deletes it. Other people's prompts are not found. */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { actorOr401 } from "@/lib/auth/org-access";
import { readPrompt } from "@/lib/ai-analyst/prompts";

export const dynamic = "force-dynamic";

type Params = { params: Promise<{ id: string }> };
const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const notFound = () => NextResponse.json({ error: "Prompt not found" }, { status: 404 });

export async function PUT(req: NextRequest, props: Params) {
  const { id } = await props.params;
  const actor = await actorOr401(req);
  if (actor instanceof NextResponse) return actor;
  if (!UUID.test(id)) return notFound();
  const p = readPrompt(await req.json().catch(() => null));
  if (p instanceof NextResponse) return p;
  const r = await prisma.aiPrompt.updateMany({ where: { id, createdById: actor.id }, data: p });
  return r.count ? NextResponse.json({ prompt: { id, ...p } }) : notFound();
}

export async function DELETE(req: NextRequest, props: Params) {
  const { id } = await props.params;
  const actor = await actorOr401(req);
  if (actor instanceof NextResponse) return actor;
  if (!UUID.test(id)) return notFound();
  const r = await prisma.aiPrompt.deleteMany({ where: { id, createdById: actor.id } });
  return r.count ? NextResponse.json({ ok: true }) : notFound();
}
