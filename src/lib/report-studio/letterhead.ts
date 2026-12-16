/**
 * Organisation letterheads for report exports — Core stub. Letterheads are a Forensicator
 * Enterprise feature: the Enterprise overlay replaces this file with one that reads the
 * organisation's uploaded letterheads (a Word .docx for Word exports, a logo and a footer line
 * for PDF and HTML). Core has none, so exports use the built-in layout.
 *
 * Keep this file's exports identical to the overlay's version.
 */
import type { Brand } from "./export-model";

export type LetterheadSummary = { id: string; name: string; isDefault: boolean; hasDocx: boolean; hasLogo: boolean };
export type Letterhead = { id: string; name: string; docx: Buffer | null; brand: Brand };

/** Whether this edition offers letterheads at all (the export dialog hides the choice in Core). */
export const LETTERHEADS_AVAILABLE = false;

export async function listLetterheads(_organizationId: string | null): Promise<LetterheadSummary[]> {
  return [];
}

/** id: a letterhead id, "default" for the organisation's default, or null for none. */
export async function loadLetterhead(_organizationId: string | null, _id: string | null): Promise<Letterhead | null> {
  return null;
}
