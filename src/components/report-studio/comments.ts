/**
 * Comment anchors: a comment quotes the text it is about, with up to 40 characters before and
 * after it, inside one paragraph (or heading, or table cell). Finding it again is a search for
 * the quote, the best match of the text around it winning; so a comment follows its text through
 * edits, and says so when its text was removed. The report's content is never changed.
 */
import { Extension, type Editor } from "@tiptap/core";
import { Plugin, PluginKey, type EditorState } from "@tiptap/pm/state";
import { Decoration, DecorationSet } from "@tiptap/pm/view";
import type { Node as PMNode } from "@tiptap/pm/model";

export type Anchor = { quote: string; prefix: string; suffix: string };
export type Anchored = { id: string; quote: string | null; prefix: string | null; suffix: string | null };

const CONTEXT = 40;
/** Inline atoms (citations, line breaks) count as one character, as they take one position. */
const ATOM = "￼";

function blockText(block: PMNode): string {
  let t = "";
  block.forEach((child) => { t += child.isText ? child.text ?? "" : ATOM; });
  return t;
}

/** The anchor of the current selection, or why there isn't one. */
export function anchorOf(state: EditorState, from: number, to: number): Anchor | { error: string } {
  if (from === to) return { error: "Select the text to comment on." };
  const $from = state.doc.resolve(Math.min(from, to)), $to = state.doc.resolve(Math.max(from, to));
  if (!$from.parent.isTextblock || $from.parent !== $to.parent) return { error: "Select text within one paragraph, heading or table cell." };
  const text = blockText($from.parent);
  const a = $from.parentOffset, b = $to.parentOffset;
  const quote = text.slice(a, b);
  if (!quote.replaceAll(ATOM, "").trim()) return { error: "Select some text, not only a citation." };
  return { quote, prefix: text.slice(Math.max(0, a - CONTEXT), a), suffix: text.slice(b, b + CONTEXT) };
}

/** The selection in the page (works when the editor is read-only), as an anchor. */
export function anchorOfDomSelection(editor: Editor): Anchor | { error: string } {
  const sel = typeof window !== "undefined" ? window.getSelection() : null;
  if (!sel || sel.isCollapsed || !sel.anchorNode || !sel.focusNode) return { error: "Select the text to comment on." };
  const dom = editor.view.dom;
  if (!dom.contains(sel.anchorNode) || !dom.contains(sel.focusNode)) return { error: "Select text in the report." };
  try {
    return anchorOf(editor.state, editor.view.posAtDOM(sel.anchorNode, sel.anchorOffset), editor.view.posAtDOM(sel.focusNode, sel.focusOffset));
  } catch {
    return { error: "Select text in the report's paragraphs (not inside a table of case data)." };
  }
}

const commonSuffix = (a: string, b: string) => { let n = 0; while (n < a.length && n < b.length && a[a.length - 1 - n] === b[b.length - 1 - n]) n++; return n; };
const commonPrefix = (a: string, b: string) => { let n = 0; while (n < a.length && n < b.length && a[n] === b[n]) n++; return n; };

/** Where each comment's text is now: id → {from, to}; missing ids are orphaned. */
export function locate(doc: PMNode, comments: Anchored[]): Map<string, { from: number; to: number }> {
  const out = new Map<string, { from: number; to: number }>();
  const wanted = comments.filter((c) => c.quote);
  if (!wanted.length) return out;
  const blocks: { start: number; text: string }[] = [];
  doc.descendants((node, pos) => {
    if (node.isTextblock) { blocks.push({ start: pos + 1, text: blockText(node) }); return false; }
    return true;
  });
  for (const c of wanted) {
    let best: { from: number; to: number; score: number } | null = null;
    for (const b of blocks) {
      for (let i = b.text.indexOf(c.quote!); i >= 0; i = b.text.indexOf(c.quote!, i + 1)) {
        const score = commonSuffix(b.text.slice(0, i), c.prefix ?? "") + commonPrefix(b.text.slice(i + c.quote!.length), c.suffix ?? "");
        if (!best || score > best.score) best = { from: b.start + i, to: b.start + i + c.quote!.length, score };
      }
    }
    if (best) out.set(c.id, { from: best.from, to: best.to });
  }
  return out;
}

type PluginState = { comments: Anchored[]; active: string | null; decos: DecorationSet; where: Map<string, { from: number; to: number }> };
export const commentsKey = new PluginKey<PluginState>("reportComments");

function build(doc: PMNode, comments: Anchored[], active: string | null): Pick<PluginState, "decos" | "where"> {
  const where = locate(doc, comments);
  const decos = [...where].map(([id, r]) => Decoration.inline(r.from, r.to, { class: id === active ? "rs-comment rs-comment-active" : "rs-comment", "data-comment-id": id }));
  return { where, decos: DecorationSet.create(doc, decos) };
}

/** Highlights the open comments' text. Update with setComments(). */
export const CommentHighlights = Extension.create({
  name: "commentHighlights",
  addProseMirrorPlugins() {
    return [new Plugin<PluginState>({
      key: commentsKey,
      state: {
        init: (_, state) => ({ comments: [], active: null, ...build(state.doc, [], null) }),
        apply(tr, value, _old, state) {
          const meta = tr.getMeta(commentsKey) as { comments?: Anchored[]; active?: string | null } | undefined;
          if (!meta && !tr.docChanged) return value;
          const comments = meta?.comments ?? value.comments;
          const active = meta && "active" in meta ? meta.active ?? null : value.active;
          return { comments, active, ...build(state.doc, comments, active) };
        },
      },
      props: { decorations: (state) => commentsKey.getState(state)?.decos },
    })];
  },
});

export function setComments(editor: Editor, comments: Anchored[], active: string | null) {
  editor.view.dispatch(editor.state.tr.setMeta(commentsKey, { comments, active }).setMeta("addToHistory", false));
}

export function commentPositions(editor: Editor): Map<string, { from: number; to: number }> {
  return commentsKey.getState(editor.state)?.where ?? new Map();
}
