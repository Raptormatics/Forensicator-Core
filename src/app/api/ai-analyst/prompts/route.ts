/** GET  /api/ai-analyst/prompts — the caller's saved prompts.
 *  POST /api/ai-analyst/prompts { title, prompt, sources } — saves one. */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { actorOr401 } from "@/lib/auth/org-access";
import { MAX_PROMPTS, PROMPT_FIELDS, readPrompt } from "@/lib/ai-analyst/prompts";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  const actor = await actorOr401(req);
  if (actor instanceof NextResponse) return actor;
  const prompts = await prisma.aiPrompt.findMany({ where: { createdById: actor.id }, orderBy: { title: "asc" }, select: PROMPT_FIELDS });
  return NextResponse.json({ prompts });
}

export async function POST(req: NextRequest) {
  const actor = await actorOr401(req);
  if (actor instanceof NextResponse) return actor;
  const p = readPrompt(await req.json().catch(() => null));
  if (p instanceof NextResponse) return p;
  if (await prisma.aiPrompt.count({ where: { createdById: actor.id } }) >= MAX_PROMPTS) {
    return NextResponse.json({ error: `You have ${MAX_PROMPTS} saved prompts: delete one first.` }, { status: 409 });
  }
  const prompt = await prisma.aiPrompt.create({ data: { ...p, createdById: actor.id }, select: PROMPT_FIELDS });
  return NextResponse.json({ prompt }, { status: 201 });
}
