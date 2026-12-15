/**
 * POST /api/evidence/items/[itemId]/send
 *   { target: "log" | "pcap" | "ram", sourceType?, osType?, hostname?, assetName?, ipAddress?, notes? }
 * Sends a stored item to an analysis in the same case (src/lib/evidence/send.ts).
 */
import { NextRequest, NextResponse } from "next/server";
import { evidenceActor, itemFor } from "@/lib/evidence/access";
import { guardCaseOpen } from "@/lib/cases/case-lock";
import { sendToLog, sendToPcap, sendToRam, sendToInvestigation, type SendResult } from "@/lib/evidence/send";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ itemId: string }> };

const str = (v: unknown) => (typeof v === "string" && v.trim() ? v.trim().slice(0, 2000) : null);

export async function POST(req: NextRequest, props: Params) {
  const { itemId } = await props.params;
  const who = await evidenceActor(req, { write: true });
  if (who instanceof NextResponse) return who;
  const loaded = await itemFor(who.actor, itemId);
  if (loaded instanceof NextResponse) return loaded;
  const { item, kase } = loaded;
  const closed = await guardCaseOpen({ caseId: kase.id }, "sending evidence to an analysis");
  if (closed) return closed;
  if (!item.blob && item.storage !== "linked") return NextResponse.json({ error: "This item has no stored bytes." }, { status: 400 });

  const body = await req.json().catch(() => ({}));
  const meta = { hostname: str(body?.hostname), assetName: str(body?.assetName), ipAddress: str(body?.ipAddress), notes: str(body?.notes) };
  const actor = { ...who.custody, id: who.actor.id };
  let result: SendResult;
  try {
    switch (body?.target) {
      case "log": result = await sendToLog(item, kase, actor, { ...meta, sourceType: str(body?.sourceType) }); break;
      case "pcap": result = await sendToPcap(item, kase, actor, meta); break;
      case "ram": result = await sendToRam(item, kase, actor, { ...meta, osType: str(body?.osType) }); break;
      case "investigation": result = await sendToInvestigation(item, kase, actor, who.actor, {
        title: str(body?.title), description: str(body?.description),
        tags: Array.isArray(body?.tags) ? (body.tags as unknown[]).filter((t): t is string => typeof t === "string").slice(0, 50) : [],
      }); break;
      default: return NextResponse.json({ error: "target must be log, pcap, ram or investigation (Host Artifacts takes a folder)." }, { status: 400 });
    }
  } catch (e) {
    console.error("[evidence/send]", e);
    return NextResponse.json({ error: `Could not send the item: ${(e as Error).message}` }, { status: 500 });
  }
  if (!result.ok) return NextResponse.json({ error: result.error }, { status: result.status });
  return NextResponse.json(result, { status: 201 });
}
