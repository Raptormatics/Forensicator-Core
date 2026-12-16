"use client";
/**
 * Comments on reports — Core stub. Comments (threads on quoted text, highlighted in the editor)
 * are a Forensicator Enterprise feature: the Enterprise overlay replaces this file with the
 * highlighter and the Comments panel. Keep the exports identical to the overlay's version.
 */
import type { AnyExtension } from "@tiptap/core";
import type { Editor } from "@tiptap/react";

export const COMMENTS_AVAILABLE = false;

/** Editor extensions comments need (the overlay's highlighter). */
export const commentExtensions: AnyExtension[] = [];

export type CommentsPanelProps = {
  reportId: string; editor: Editor; canComment: boolean; onClose: () => void;
  onCount: (open: number) => void;
  /** Bumped by the editor's Comment button: start a comment on the selected text. */
  startDraft: number;
};

export function CommentsPanel(_props: CommentsPanelProps) {
  return null;
}
