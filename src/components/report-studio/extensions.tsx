"use client";
/**
 * Forensicator's TipTap nodes: citation (inline), liveBlock (a table of case data) and
 * pageBreak. Their attributes are the JSON shapes in src/lib/report-studio/doc.ts.
 */
import { Node, mergeAttributes } from "@tiptap/core";
import { NodeViewWrapper, ReactNodeViewRenderer, type NodeViewProps } from "@tiptap/react";
import { useState } from "react";
import { Link2, Loader2, RefreshCw, Trash2 } from "lucide-react";
import type { CitationAttrs, LiveAttrs } from "@/lib/report-studio/doc";

const jsonAttr = (name: string, fallback: unknown) => ({
  default: fallback,
  parseHTML: (el: HTMLElement) => { try { return JSON.parse(el.getAttribute(`data-${name}`) ?? "null") ?? fallback; } catch { return fallback; } },
  renderHTML: (attrs: Record<string, unknown>) => ({ [`data-${name}`]: JSON.stringify(attrs[name]) }),
});

const CITE_COLOR: Record<string, string> = { evidence: "#0f766e", finding: "#b45309", timeline: "#4338ca", ioc: "#be123c", analysis: "#475569" };

function CitationView({ node }: NodeViewProps) {
  const a = node.attrs as CitationAttrs;
  return (
    <NodeViewWrapper as="span" className="rs-cite" style={{ borderColor: CITE_COLOR[a.kind] ?? "#475569" }} title={`${a.kind}${a.detail ? `: ${a.detail}` : ""}`}>
      <Link2 className="inline h-3 w-3 mr-0.5" style={{ color: CITE_COLOR[a.kind] }} />{a.label}
    </NodeViewWrapper>
  );
}

export const Citation = Node.create({
  name: "citation",
  group: "inline",
  inline: true,
  atom: true,
  selectable: true,
  addAttributes() {
    return { kind: { default: "evidence" }, id: { default: "" }, label: { default: "" }, detail: { default: null }, href: { default: null } };
  },
  parseHTML() { return [{ tag: "span[data-citation]" }]; },
  renderHTML({ HTMLAttributes, node }) { return ["span", mergeAttributes(HTMLAttributes, { "data-citation": "" }), String(node.attrs.label)]; },
  renderText({ node }) { return `[${node.attrs.label}]`; },
  addNodeView() { return ReactNodeViewRenderer(CitationView); },
});

/** Refreshing a live block: provided by the editor page (it knows the report). */
export type LiveRefresher = (attrs: LiveAttrs) => Promise<LiveAttrs | null>;

function LiveBlockView({ node, updateAttributes, deleteNode, editor, extension }: NodeViewProps) {
  const a = node.attrs as LiveAttrs;
  const [busy, setBusy] = useState(false);
  const refresh = (extension.options as { refresh?: LiveRefresher }).refresh;
  const editable = editor.isEditable;
  const shown = a.rows.slice(0, 50);
  return (
    <NodeViewWrapper className="rs-live" data-drag-handle="">
      <div className="rs-live-head" contentEditable={false}>
        <strong>{a.title}</strong>
        <span className="rs-live-meta">{a.total > a.rows.length ? `${a.rows.length} of ${a.total}` : `${a.total}`} row{a.total === 1 ? "" : "s"} · data as of {a.refreshedAt.replace("T", " ").slice(0, 16)} UTC</span>
        {editable && (
          <span className="rs-live-actions">
            {refresh && <button type="button" title="Refresh from the case's current data" disabled={busy} onClick={async () => { setBusy(true); const n = await refresh(a); setBusy(false); if (n) updateAttributes(n); }}>{busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}</button>}
            <button type="button" title="Rename" onClick={() => { const t = prompt("Table title", a.title); if (t) updateAttributes({ title: t }); }}>Aa</button>
            <button type="button" title="Remove this table" onClick={() => deleteNode()}><Trash2 className="h-3.5 w-3.5" /></button>
          </span>
        )}
      </div>
      <div contentEditable={false} className="rs-live-body">
        {a.rows.length === 0 ? <p className="rs-live-empty">None.</p> : (
          <table>
            <thead><tr>{a.columns.map((c) => <th key={c}>{c}</th>)}</tr></thead>
            <tbody>{shown.map((r, i) => <tr key={i}>{r.cells.map((c, j) => <td key={j}>{c}</td>)}</tr>)}</tbody>
          </table>
        )}
        {a.rows.length > shown.length && <p className="rs-live-empty">… {a.rows.length - shown.length} more rows in the export.</p>}
      </div>
    </NodeViewWrapper>
  );
}

export const LiveBlock = Node.create<{ refresh?: LiveRefresher }>({
  name: "liveBlock",
  group: "block",
  atom: true,
  draggable: true,
  addOptions() { return { refresh: undefined }; },
  addAttributes() {
    return {
      kind: { default: "findings" }, params: jsonAttr("params", {}), title: { default: "" }, columns: jsonAttr("columns", []),
      rows: jsonAttr("rows", []), total: { default: 0 }, refreshedAt: { default: "" },
    };
  },
  parseHTML() { return [{ tag: "div[data-live-block]" }]; },
  renderHTML({ HTMLAttributes }) { return ["div", mergeAttributes(HTMLAttributes, { "data-live-block": "" })]; },
  addNodeView() { return ReactNodeViewRenderer(LiveBlockView); },
});

export const PageBreak = Node.create({
  name: "pageBreak",
  group: "block",
  atom: true,
  parseHTML() { return [{ tag: "div[data-page-break]" }]; },
  renderHTML() { return ["div", { "data-page-break": "", class: "rs-page-break" }, "Page break"]; },
});
