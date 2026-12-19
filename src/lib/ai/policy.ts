/**
 * AI governance — Core stub. Forensicator Enterprise replaces this file to enforce an
 * organization's AI policy: who may use AI, which case data may go to an AI service on the
 * network and to one outside it, and masking of sensitive values before they leave. Core allows
 * everything the case access rules allow and masks nothing. Keep the exports identical to the
 * overlay's version. Used through openCaseAi (case-ai.ts), never around it.
 */
import type { AuthActor } from "@/lib/auth/api-guard";
import type { SourceId } from "@/lib/ai-analyst/sources";

export const POLICY_AVAILABLE = false;

/** The features that send case data to the AI service. */
export type AiUse = "analyst" | "finding_analysis" | "correlation" | "report_draft";

export type AiPolicy = {
  allowed: boolean;
  reason?: string;
  /** AI Analyst sources that may be sent to the configured service (null: all). */
  sources: SourceId[] | null;
  /** What is masked before anything is sent, in words for the user (empty: nothing). */
  masks: string[];
};

/** actor: who asks; null for work already accepted, when only the data rules are checked. */
export async function aiPolicy(_ctx: { use: AiUse; organizationId: string | null; external: boolean; actor: AuthActor | null }): Promise<AiPolicy> {
  return { allowed: true, sources: null, masks: [] };
}

/** Replaces sensitive values with codes, the same code for the same value, and puts them back. */
export type Masker = {
  mask(text: string): string;
  /** json: the text is JSON, so restored values are escaped for it. */
  unmask(text: string, opts?: { json?: boolean }): string;
  /** A reply still being written, without the code it may stop in the middle of. */
  settled(text: string): string;
  /** Told to the model with every prompt. */
  note: string;
  /** Values replaced so far, by kind, e.g. { "host names": 3 }. */
  counts(): Record<string, number>;
};

export type MaskScope = {
  organizationId: string | null; external: boolean;
  /** Where the names to look for come from. */
  caseIds?: string[]; investigationIds?: string[]; hosts?: string[]; users?: string[];
};

/** The masker for one piece of work, or null when nothing needs masking. */
export async function caseMasker(_scope: MaskScope): Promise<Masker | null> {
  return null;
}
