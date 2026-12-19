/** Loading a case or conversation for an AI Analyst route, with the case's access rules (as the
 *  Evidence Store and Report Studio: other organizations' cases are not found; Enterprise read-only
 *  roles can read conversations, not ask; closed cases can be read, not asked about). */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { evidenceActor, caseFor, isClosed } from "@/lib/evidence/access";
import { canAccessOrg } from "@/lib/auth/org-access";

/** ask: put a question or change a conversation; stop: cancel an answer, also on a case closed since. */
type Opts = { ask?: boolean; stop?: boolean };

export async function analystCase(req: NextRequest, caseId: string, opts: Opts = {}) {
  const who = await evidenceActor(req, { write: opts.ask || opts.stop });
  if (who instanceof NextResponse) {
    return who.status === 403 ? NextResponse.json({ error: "Your role can read AI conversations but not ask questions or change them." }, { status: 403 }) : who;
  }
  const kase = await caseFor(who.actor, caseId);
  if (kase instanceof NextResponse) return kase;
  if (opts.ask && isClosed(kase)) return NextResponse.json({ error: "This case is closed: its AI conversations can be read, but no new questions asked. Reopen the case to ask." }, { status: 403 });
  return { who, kase };
}

export async function analystConversation(req: NextRequest, id: string, opts: Opts = {}) {
  const conv = await prisma.aiConversation.findUnique({ where: { id } }).catch(() => null);
  if (!conv) return NextResponse.json({ error: "Conversation not found" }, { status: 404 });
  const l = await analystCase(req, conv.caseId, opts);
  if (l instanceof NextResponse) return l.status === 404 ? NextResponse.json({ error: "Conversation not found" }, { status: 404 }) : l;
  // An answer across cases says what is in each: whoever reads it must have access to all of them.
  const compared = conv.comparedCaseIds.length
    ? await prisma.case.findMany({ where: { id: { in: conv.comparedCaseIds } }, select: { id: true, caseSeq: true, title: true, status: true, organizationId: true }, orderBy: { caseSeq: "asc" } })
    : [];
  if (compared.some((c) => !canAccessOrg(l.who.actor, c.organizationId))) return NextResponse.json({ error: "Conversation not found" }, { status: 404 });
  return { ...l, conv, compared };
}

export const caseRef = (c: { caseSeq: number }) => `CASE-${String(c.caseSeq).padStart(4, "0")}`;

/** Questions are 4,000 characters at most; sources must be known ones. */
export function readQuestion(body: unknown, known: readonly string[]): { question: string; sources: string[] } | NextResponse {
  const b = (body && typeof body === "object" ? body : {}) as Record<string, unknown>;
  const question = typeof b.question === "string" ? b.question.trim() : "";
  if (!question) return NextResponse.json({ error: "Type a question." }, { status: 400 });
  if (question.length > 4000) return NextResponse.json({ error: "The question is limited to 4,000 characters." }, { status: 400 });
  const sources = Array.isArray(b.sources) ? [...new Set(b.sources.filter((s): s is string => typeof s === "string" && known.includes(s)))] : [];
  if (!sources.length) return NextResponse.json({ error: "Select at least one source of case data." }, { status: 400 });
  return { question, sources };
}

/** An answer still "running" this long after it started was lost (a restart): shown as failed. */
export const STALE_MS = 120 * 60_000;
