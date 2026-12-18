/** An analyst's own saved prompts: what a request may hold. */
import { NextResponse } from "next/server";
import { readQuestion } from "./access";
import { SOURCE_IDS } from "./sources";

export const MAX_PROMPTS = 100;
export const PROMPT_FIELDS = { id: true, title: true, prompt: true, sources: true } as const;

export function readPrompt(body: unknown): { title: string; prompt: string; sources: string[] } | NextResponse {
  const b = (body && typeof body === "object" ? body : {}) as Record<string, unknown>;
  const title = typeof b.title === "string" ? b.title.replace(/\s+/g, " ").trim().slice(0, 80) : "";
  if (!title) return NextResponse.json({ error: "Give the prompt a name." }, { status: 400 });
  const q = readQuestion({ question: b.prompt, sources: b.sources }, SOURCE_IDS);
  return q instanceof NextResponse ? q : { title, prompt: q.question, sources: q.sources };
}
