"use client";
/**
 * Enterprise slot in the report editor — Core stub, renders nothing. The Enterprise overlay
 * replaces this file with the review controls (Request review, Approve, Return with comments)
 * and the review banner. Keep the props identical to the overlay's version.
 */
import type { ReviewInfo } from "@/lib/report-studio/review";

export type ReviewSlotProps = {
  place: "actions" | "banner";
  reportId: string;
  status: string;
  latestRevision: number;
  review: ReviewInfo | null;
  caseClosed: boolean;
  /** Saves pending edits as a revision first (a review is of a saved revision); false if it failed. */
  saveFirst: () => Promise<boolean>;
  /** Reload the report after a change. */
  onChanged: () => void;
};

export function ReviewSlot(_props: ReviewSlotProps) {
  return null;
}
