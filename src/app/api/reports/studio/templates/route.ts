/** GET /api/reports/studio/templates — the built-in report templates. */
import { NextRequest, NextResponse } from "next/server";
import { evidenceActor } from "@/lib/evidence/access";
import { TEMPLATES } from "@/lib/report-studio/templates";
import { LANGUAGES } from "@/lib/report-studio/i18n";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  const who = await evidenceActor(req);
  if (who instanceof NextResponse) return who;
  return NextResponse.json({ templates: TEMPLATES.map((t) => ({ id: t.id, group: t.group, name: t.name, description: t.description, outline: t.outline })), languages: LANGUAGES });
}
