/**
 * Report review and approval — Core stub. Review (Request review → Approve / Return with
 * comments) is a Forensicator Enterprise feature: the Enterprise overlay replaces this file.
 * Core has Draft → Final: whoever can edit a report can finalise it.
 *
 * Keep this file's exports identical to the overlay's version.
 */
import type { AuthActor } from "@/lib/auth/api-guard";

export const REVIEW_AVAILABLE = false;

/** What the editor shows about the review (Enterprise), or null. */
export type ReviewInfo = {
  /** The open review request, if the report is in review. */
  open: { id: string; revision: number; requestedBy: string | null; requestedAt: string; reviewer: string | null; note: string | null } | null;
  /** Earlier requests and decisions, newest first. */
  history: { id: string; revision: number; requestedBy: string | null; requestedAt: string; decision: string | null; decidedBy: string | null; decidedAt: string | null; decisionNote: string | null }[];
  approvalRequired: boolean;
  /** What this user can do now. */
  canRequest: boolean;
  canDecide: boolean;
  /** The requester (or an admin) can take an open request back. */
  canWithdraw: boolean;
  /** Why this user can't decide, when there is an open request. */
  decideBlocked: string | null;
};

type ReportRef = { id: string; organizationId: string | null; status: string; createdById: string };

export async function reviewInfo(_actor: AuthActor, _report: ReportRef): Promise<ReviewInfo | null> {
  return null;
}

/** Open comment threads on the report (comments are Enterprise; Core has none). */
export async function openCommentCount(_reportId: string): Promise<number> {
  return 0;
}

/** Whether this user may finalise the report directly (without an approval). */
export async function finalisePolicy(_actor: AuthActor, _report: ReportRef): Promise<{ allowed: true } | { allowed: false; reason: string }> {
  return { allowed: true };
}
