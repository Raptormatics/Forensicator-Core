/**
 * AI Analyst governance — Core stub. Forensicator Enterprise replaces this file to enforce an
 * organization's AI policy: which roles may ask, which sources may be sent to which provider,
 * masking of case data before it reaches a cloud model, and usage limits. Core allows everything
 * the case access rules allow. Keep the exports identical to the overlay's version.
 */
import type { AuthActor } from "@/lib/auth/api-guard";
import type { SourceId } from "./sources";

export const POLICY_AVAILABLE = false;

export type AnalystPolicy = {
  /** May this person ask a question? */
  allowed: boolean;
  reason?: string;
  /** Sources this person may send to the configured provider (null: all). */
  sources: SourceId[] | null;
};

export async function analystPolicy(_actor: AuthActor, _ctx: { organizationId: string | null; provider: string; external: boolean }): Promise<AnalystPolicy> {
  return { allowed: true, sources: null };
}

/** Applied to every piece of case data before it is put in a prompt (Enterprise: masking rules). */
export async function prepareEvidence(_organizationId: string | null, _ctx: { external: boolean }): Promise<(text: string) => string> {
  return (text) => text;
}
