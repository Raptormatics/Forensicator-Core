"use client";

/**
 * Enterprise slots on the AI Analyst page — Core stubs, rendering nothing. The Enterprise overlay
 * replaces this file with the organization's shared prompts and the picker of other cases to read
 * with this one. Keep the exports identical to the overlay's version.
 */
import type { ReactNode } from "react";

export type UsablePrompt = { prompt: string; sources: string[] };

/** Prompts shared with the organization. panel: their list, in the Prompts menu; button: share the
 *  question in the box; form: naming the one being shared or changed. */
export function useSharedPrompts(_o: {
  /** What is in the question box, and the context selected. */
  question: string; sources: string[];
  /** Puts a prompt in the box and selects its context. */
  apply: (p: UsablePrompt) => void;
}): { panel: ReactNode; button: ReactNode; form: ReactNode; editing: boolean } {
  return { panel: null, button: null, form: null, editing: false };
}

export type ComparedCase = { id: string; ref: string; title: string };
type SourceCount = { id: string; available: boolean; count: number; summary: string };

/** Other cases the next question reads. */
export function useComparedCases(_o: {
  caseId: string; cases: { id: string; caseSeq: number; title: string; status: string }[];
  /** How many other cases may be picked. */
  max: number;
  /** The open conversation's, which can't be changed; null when starting a new one. */
  fixed: ComparedCase[] | null;
  disabled: boolean;
}): { ids: string[]; /** What each of them holds. */ holds: { ref: string; sources: SourceCount[] }[]; picker: ReactNode } {
  return NONE;
}
const NONE = { ids: [], holds: [], picker: null };
