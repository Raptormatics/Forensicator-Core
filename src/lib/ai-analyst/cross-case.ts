/**
 * Questions across cases — Core stub. Forensicator Enterprise replaces this file: an analyst can
 * add other cases of the same organization to a conversation, and the values seen in more than one
 * of them are worked out in SQL and given to the model. Core asks about one case at a time.
 *
 * Keep this file's exports identical to the overlay's version.
 */
import { NextResponse } from "next/server";
import type { AuthActor } from "@/lib/auth/api-guard";
import type { EvidenceCase } from "@/lib/evidence/access";
import type { PromptTemplate } from "./templates";
import type { CaseContext, RefBook, SourceId } from "./sources";

export const CROSS_CASE_AVAILABLE = false;
/** Other cases one conversation may read. */
export const MAX_COMPARED = 0;

/** Suggested prompts offered while other cases are selected. */
export const CROSS_CASE_TEMPLATES: PromptTemplate[] = [];

/** The other cases a request names, checked against what the actor may read; or the refusal. */
export async function casesToCompare(_actor: AuthActor, _home: EvidenceCase, raw: unknown): Promise<string[] | NextResponse> {
  return Array.isArray(raw) && raw.length
    ? NextResponse.json({ error: "Questions across cases are part of Forensicator Enterprise." }, { status: 403 })
    : [];
}

/** lines: one per value, starting with its citation id; total: how many values are shared; verdict:
 *  what they amount to, in a sentence for the model and the analyst. */
export type SharedValues = { lines: string[]; total: number; telling: number; verdict: string };

/** Values seen in more than one of the cases, in the selected sources only. */
export async function sharedValues(_cases: { ref: string; ctx: CaseContext }[], _sources: SourceId[], _book: RefBook): Promise<SharedValues | null> {
  return null;
}
