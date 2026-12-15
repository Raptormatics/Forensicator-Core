"use client";
/**
 * Browses a case's Evidence Store to pick a file (Log, PCAP and RAM upload pages) or a
 * folder (Host Artifacts upload page). Files the analysis can't take are shown, greyed out.
 */
import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { Check, ChevronRight, File as FileIcon, Folder, Loader2 } from "lucide-react";
import { formatBytes } from "@/lib/evidence/client-upload";

export type PickedItem = { id: string; name: string; kind: string; sizeBytes: string; sha256: string };
export type PickedFolder = { id: string | null; path: string; name: string | null };

type Listing = {
  trail: { id: string; name: string }[];
  folders: { id: string; name: string; items: number; folders: number }[];
  items: PickedItem[];
};

export function EvidencePicker(props: {
  caseId: string;
  mode: "file" | "folder";
  /** Why a file can't be used, or null when it can. */
  reject?: (item: PickedItem) => string | null;
  selectedId?: string | null;
  onPickFile?: (item: PickedItem) => void;
  onPickFolder?: (folder: PickedFolder) => void;
}) {
  const { caseId, mode, reject, selectedId, onPickFile, onPickFolder } = props;
  const [folderId, setFolderId] = useState<string | null>(null);
  const [data, setData] = useState<Listing | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setData(null);
    const res = await fetch(`/api/cases/${caseId}/evidence${folderId ? `?folderId=${folderId}` : ""}`);
    const body = await res.json().catch(() => ({}));
    if (!res.ok) { setError(body.error ?? `HTTP ${res.status}`); return; }
    setError(null);
    setData(body);
  }, [caseId, folderId]);
  useEffect(() => { load(); }, [load]);

  if (error) return <p className="text-xs text-red-400">{error}</p>;
  if (!data) return <p className="text-xs text-zinc-500 flex items-center gap-2"><Loader2 className="h-3.5 w-3.5 animate-spin" /> Loading the Evidence Store…</p>;

  const here = "/" + data.trail.map((t) => t.name).join("/");
  const empty = data.folders.length === 0 && data.items.length === 0;

  return (
    <div className="rounded-lg border border-zinc-800 bg-zinc-950/60">
      <div className="flex items-center justify-between gap-2 border-b border-zinc-800 px-3 py-2">
        <nav className="flex flex-wrap items-center gap-1 text-xs">
          <button type="button" onClick={() => setFolderId(null)} className={data.trail.length ? "text-zinc-400 hover:text-zinc-100" : "text-zinc-100"}>Evidence</button>
          {data.trail.map((t) => (
            <span key={t.id} className="flex items-center gap-1">
              <ChevronRight className="h-3 w-3 text-zinc-600" />
              <button type="button" onClick={() => setFolderId(t.id)} className="text-zinc-400 hover:text-zinc-100">{t.name}</button>
            </span>
          ))}
        </nav>
        <Link href={`/cases/${caseId}/evidence`} target="_blank" className="text-[11px] text-zinc-500 hover:text-zinc-300">Open the Evidence Store ↗</Link>
      </div>
      <ul className="max-h-72 overflow-auto divide-y divide-zinc-800/60 text-sm">
        {data.folders.map((f) => (
          <li key={f.id}>
            <button type="button" onClick={() => setFolderId(f.id)} className="flex w-full items-center gap-2 px-3 py-1.5 text-left text-zinc-200 hover:bg-zinc-800/50">
              <Folder className="h-4 w-4 text-amber-400" /> {f.name}
              <span className="ml-auto text-[11px] text-zinc-500">{f.items + f.folders} item{f.items + f.folders === 1 ? "" : "s"}</span>
            </button>
          </li>
        ))}
        {data.items.map((it) => {
          const why = mode === "file" ? reject?.(it) ?? null : "Pick a folder";
          const selected = selectedId === it.id;
          return (
            <li key={it.id}>
              <button
                type="button"
                disabled={!!why}
                title={why ?? undefined}
                onClick={() => onPickFile?.(it)}
                className={`flex w-full items-center gap-2 px-3 py-1.5 text-left ${why ? "text-zinc-600 cursor-not-allowed" : selected ? "bg-teal-900/30 text-teal-200" : "text-zinc-200 hover:bg-zinc-800/50"}`}
              >
                {selected ? <Check className="h-4 w-4 text-teal-400" /> : <FileIcon className="h-4 w-4 text-zinc-500" />}
                <span className="truncate">{it.name}</span>
                <span className="ml-auto shrink-0 text-[11px] text-zinc-500">{formatBytes(it.sizeBytes)}</span>
              </button>
            </li>
          );
        })}
        {empty && <li className="px-3 py-4 text-center text-xs text-zinc-500">{data.trail.length ? "This folder is empty." : "This case's Evidence Store is empty."}</li>}
      </ul>
      {mode === "folder" && (
        <div className="flex items-center justify-between border-t border-zinc-800 px-3 py-2 text-xs">
          <span className="text-zinc-500">Choose the folder holding the collector output (or its WindowsArtifacts / LinuxArtifacts / MacArtifacts folder).</span>
          <button type="button" onClick={() => onPickFolder?.({ id: folderId, path: here, name: data.trail.length ? data.trail[data.trail.length - 1].name : null })}
            className="shrink-0 rounded-md bg-teal-600 px-2.5 py-1 text-white hover:bg-teal-500">Use {here}</button>
        </div>
      )}
    </div>
  );
}

/** "Upload a new file" / "From the Evidence Store" switch for the analysis upload pages. */
export function EvidenceSourceToggle({ value, onChange, newLabel = "Upload a new file" }: { value: "new" | "store"; onChange: (v: "new" | "store") => void; newLabel?: string }) {
  const btn = (v: "new" | "store", label: string) => (
    <button type="button" onClick={() => onChange(v)}
      className={`rounded-md px-3 py-1.5 text-xs font-medium ${value === v ? "bg-teal-900/40 text-teal-300 border border-teal-700" : "border border-zinc-800 text-zinc-400 hover:text-zinc-200"}`}>{label}</button>
  );
  return (
    <div className="mb-3 space-y-1.5">
      <div className="flex gap-2">{btn("new", newLabel)}{btn("store", "From the Evidence Store")}</div>
      {value === "new" && <p className="text-[11px] text-zinc-500">The file is first kept in this case&apos;s Evidence Store (hashed, with a custody log), then analysed from there.</p>}
    </div>
  );
}
