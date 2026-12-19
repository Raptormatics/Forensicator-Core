/** GET /api/ai-analyst — whether AI is set up (and where case data would go), the suggested
 *  prompts and the context sources. */
import { NextRequest, NextResponse } from "next/server";
import { actorOr401 } from "@/lib/auth/org-access";
import { getAiConfig } from "@/lib/settings/system";
import { PROMPT_TEMPLATES } from "@/lib/ai-analyst/templates";
import { SOURCE_IDS, SOURCE_INFO } from "@/lib/ai-analyst/sources";
import { PROVIDER_NAME } from "@/lib/ai-analyst/run";
import { isExternalAi } from "@/lib/ai/provider";
import { aiPolicy } from "@/lib/ai/policy";
import { CROSS_CASE_TEMPLATES, MAX_COMPARED } from "@/lib/ai-analyst/cross-case";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  const actor = await actorOr401(req);
  if (actor instanceof NextResponse) return actor;
  const ai = await getAiConfig();
  const external = isExternalAi(ai);
  const policy = await aiPolicy({ use: "analyst", organizationId: actor.organizationIds[0] ?? null, external, actor });
  return NextResponse.json({
    ai: { enabled: ai.enabled, provider: PROVIDER_NAME[ai.provider] ?? ai.provider, model: ai.model, external, host: external ? null : ai.host },
    policy: { allowed: policy.allowed, reason: policy.reason ?? null, sources: policy.sources, masks: policy.masks },
    sources: SOURCE_IDS.map((id) => ({ id, ...SOURCE_INFO[id] })),
    templates: PROMPT_TEMPLATES,
    /** Questions across cases (Enterprise): how many other cases one may read, and prompts for it. */
    crossCase: { max: MAX_COMPARED, templates: CROSS_CASE_TEMPLATES },
  });
}
