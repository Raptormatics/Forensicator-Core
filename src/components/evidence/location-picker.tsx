"use client";
/** "Add from location": browse an evidence location, tick files or folders, and link them
 *  (read in place) or copy them into the case's store. */
import { useCallback, useEffect, useState } from "react";
import { ArrowUp, File as FileIcon, Folder, HardDrive, Link2, Loader2, Copy, X } from "lucide-react";
import { formatBytes } from "@/lib/evidence/client-upload";

type Loc = { id: string; name: string; note: string | null };
type Entry = { name: string; type: "dir" | "file" | "other"; size: string; modified: string | null };

export function LocationPicker({ caseId, folderId, folderLabel, onClose, onAdded }: {
  caseId: string; folderId: string | null; folderLabel: string; onClose: () => void;
  /** result: what the API returned (link: the items created; copy: the jobs queued). */
  onAdded: (message: string, result: { mode: "link" | "copy"; items?: { id: string; name: string; kind: string }[] }) => void;
}) {
  const [locations, setLocations] = useState<Loc[] | null>(null);
  const [loc, setLoc] = useState<Loc | null>(null);
  const [path, setPath] = useState("");
  const [entries, setEntries] = useState<Entry[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [picked, setPicked] = useState<Map<string, Entry>>(new Map());
  const [expectedHash, setExpectedHash] = useState("");
  const [busy, setBusy] = useState<"link" | "copy" | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetch(`/api/cases/${caseId}/evidence/locations`).then((r) => r.json()).then((b) => {
      setLocations(b.locations ?? []);
      if (b.locations?.length === 1) setLoc(b.locations[0]);
    });
  }, [caseId]);

  const browse = useCallback(async (p: string, off = 0) => {
    if (!loc) return;
    setError(null);
    const res = await fetch(`/api/cases/${caseId}/evidence/locations/${loc.id}?path=${encodeURIComponent(p)}&offset=${off}&limit=500`);
    const body = await res.json().catch(() => ({}));
    if (!res.ok) { setError(body.error ?? "Could not read the location."); return; }
    setPath(body.path); setEntries(body.entries); setTotal(body.total); setOffset(off);
  }, [caseId, loc]);
  useEffect(() => { if (loc) { setPicked(new Map()); browse(""); } }, [loc, browse]);

  const full = (name: string) => (path ? `${path}/${name}` : name);
  const toggle = (e: Entry) => setPicked((m) => { const n = new Map(m); const k = full(e.name); if (n.has(k)) n.delete(k); else n.set(k, e); return n; });
  const pickedFiles = [...picked.values()];
  const knownBytes = pickedFiles.reduce((a, e) => a + Number(e.size), 0);
  const hasFolder = pickedFiles.some((e) => e.type === "dir");

  async function add(mode: "link" | "copy") {
    if (!loc || picked.size === 0) return;
    setBusy(mode); setError(null);
    const res = await fetch(`/api/cases/${caseId}/evidence/from-location`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ locationId: loc.id, paths: [...picked.keys()], mode, folderId, expectedHash: expectedHash.trim() || null }),
    });
    const body = await res.json().catch(() => ({}));
    setBusy(null);
    if (!res.ok) { setError(body.error ?? "Could not add the files."); return; }
    onAdded(mode === "link"
      ? `Linked ${body.files} file(s) (${body.sizeText}) from ${loc.name}. They are being hashed.`
      : `Copying ${body.files} file(s) (${body.sizeText}) from ${loc.name} into the store.`, body);
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
      <div className="w-[760px] max-w-full max-h-[90vh] flex flex-col rounded-lg border border-zinc-800 bg-zinc-950 shadow-2xl">
        <div className="flex items-center justify-between px-5 py-3 border-b border-zinc-800">
          <div>
            <h2 className="text-sm font-semibold text-zinc-100">Add from an evidence location</h2>
            <p className="text-xs text-zinc-500">Into {folderLabel}</p>
          </div>
          <button onClick={onClose} className="text-zinc-500 hover:text-zinc-200"><X className="h-4 w-4" /></button>
        </div>

        {locations === null ? (
          <div className="p-6 text-sm text-zinc-500 flex items-center gap-2"><Loader2 className="h-4 w-4 animate-spin" /> Loading…</div>
        ) : locations.length === 0 ? (
          <p className="p-6 text-sm text-zinc-400">No evidence location is available to this case. An administrator can add one in Settings → Evidence Storage → Evidence locations.</p>
        ) : (
          <>
            <div className="flex items-center gap-2 px-5 py-2 border-b border-zinc-800 text-xs">
              <HardDrive className="h-3.5 w-3.5 text-zinc-500" />
              <select value={loc?.id ?? ""} onChange={(e) => setLoc(locations.find((l) => l.id === e.target.value) ?? null)}
                className="rounded border border-zinc-800 bg-zinc-900 px-2 py-1 text-zinc-200">
                <option value="" disabled>Choose a location…</option>
                {locations.map((l) => <option key={l.id} value={l.id}>{l.name}</option>)}
              </select>
              {loc && <>
                <button disabled={!path} onClick={() => browse(path.split("/").slice(0, -1).join("/"))} className="text-zinc-400 hover:text-zinc-100 disabled:text-zinc-700" title="Up"><ArrowUp className="h-3.5 w-3.5" /></button>
                <span className="truncate text-zinc-400">/{path}</span>
              </>}
            </div>
            <div className="flex-1 overflow-auto">
              <table className="w-full text-xs">
                <tbody className="divide-y divide-zinc-900">
                  {entries.map((e) => {
                    const k = full(e.name);
                    return (
                      <tr key={k} className="hover:bg-zinc-900">
                        <td className="w-8 pl-5"><input type="checkbox" disabled={e.type === "other"} checked={picked.has(k)} onChange={() => toggle(e)} /></td>
                        <td className="py-1.5">
                          {e.type === "dir"
                            ? <button onClick={() => browse(k)} className="flex items-center gap-2 text-zinc-200 hover:text-white"><Folder className="h-3.5 w-3.5 text-amber-400" />{e.name}</button>
                            : <span className={`flex items-center gap-2 ${e.type === "other" ? "text-zinc-600" : "text-zinc-300"}`} title={e.type === "other" ? "Not a regular file, or a link leading outside the location" : undefined}><FileIcon className="h-3.5 w-3.5 text-zinc-500" />{e.name}</span>}
                        </td>
                        <td className="pr-3 text-right text-zinc-500">{e.type === "file" ? formatBytes(e.size) : ""}</td>
                        <td className="pr-5 text-right text-zinc-600">{e.modified ? new Date(e.modified).toLocaleString() : ""}</td>
                      </tr>
                    );
                  })}
                  {loc && entries.length === 0 && <tr><td colSpan={4} className="px-5 py-6 text-center text-zinc-500">This folder is empty.</td></tr>}
                </tbody>
              </table>
              {total > entries.length && (
                <div className="flex justify-between px-5 py-2 text-xs text-zinc-500">
                  <button disabled={offset === 0} onClick={() => browse(path, Math.max(0, offset - 500))} className="disabled:text-zinc-700">‹ Prev</button>
                  <span>{offset + 1}–{offset + entries.length} of {total}</span>
                  <button disabled={offset + entries.length >= total} onClick={() => browse(path, offset + 500)} className="disabled:text-zinc-700">Next ›</button>
                </div>
              )}
            </div>
          </>
        )}

        {error && <p className="px-5 py-2 text-xs text-red-400 border-t border-zinc-800">{error}</p>}
        {loc && (
          <div className="px-5 py-3 border-t border-zinc-800 space-y-2">
            <p className="text-xs text-zinc-400">
              {picked.size === 0 ? "Tick files or folders. A folder brings everything under it, keeping its folders."
                : `${picked.size} selected${hasFolder ? " (folders included)" : ` · ${formatBytes(knownBytes)}`}`}
            </p>
            {picked.size === 1 && !hasFolder && (
              <input value={expectedHash} onChange={(e) => setExpectedHash(e.target.value)} placeholder="Expected hash (optional)"
                className="w-full rounded border border-zinc-800 bg-zinc-900 px-2 py-1 font-mono text-xs text-zinc-200" />
            )}
            <div className="flex items-start gap-3">
              <button disabled={!picked.size || !!busy} onClick={() => add("link")} className="flex items-center gap-1.5 rounded-md bg-teal-600 px-3 py-1.5 text-xs text-white hover:bg-teal-500 disabled:opacity-50">
                {busy === "link" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Link2 className="h-3.5 w-3.5" />} Link
              </button>
              <button disabled={!picked.size || !!busy} onClick={() => add("copy")} className="flex items-center gap-1.5 rounded-md border border-zinc-700 px-3 py-1.5 text-xs text-zinc-200 hover:border-zinc-500 disabled:opacity-50">
                {busy === "copy" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Copy className="h-3.5 w-3.5" />} Copy into the case
              </button>
              <p className="text-[11px] text-zinc-500 leading-snug">
                <b className="text-zinc-400">Link</b> reads the files where they are: instant, uses no storage, not counted in the quota.
                {" "}<b className="text-zinc-400">Copy</b> stores a copy in the Evidence Store; it counts against the quota.
              </p>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
