"use client";
/** The files collected from a disk image into its case's Evidence Store, shown on the image's
 *  page so they can be opened or downloaded without going back to the case. Reloads when
 *  refreshKey changes (a collect or analyse job finished). */
import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { Download, FolderOpen, Loader2, PackageOpen, Search } from "lucide-react";
import { formatBytes } from "@/lib/evidence/client-upload";

type Collected = {
  id: string; name: string; sizeBytes: string; sha256: string | null; hashStatus: string; createdAt: string;
  folderId: string | null; folderPath: string;
  from: { volume: string | null; volumeLabel: string | null; path: string | null; stream: string | null };
};
type Page = { total: number; totalBytes: string; matching: number; offset: number; pageSize: number; items: Collected[] };

export function CollectedFromImage({ itemId, caseId, refreshKey }: { itemId: string; caseId: string; refreshKey?: number }) {
  const [page, setPage] = useState<Page | null>(null);
  const [items, setItems] = useState<Collected[]>([]);
  const [q, setQ] = useState("");
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Typing settles for a moment before searching.
  useEffect(() => { const t = setTimeout(() => setQuery(q.trim()), 300); return () => clearTimeout(t); }, [q]);

  const load = useCallback(async (offset: number) => {
    setLoading(true);
    const res = await fetch(`/api/evidence/items/${itemId}/collected?offset=${offset}${query ? `&q=${encodeURIComponent(query)}` : ""}`);
    const body = await res.json().catch(() => ({}));
    setLoading(false);
    if (!res.ok) { setError(body.error ?? "Could not list the collected files."); return; }
    setError(null);
    setPage(body);
    setItems((prev) => (offset === 0 ? body.items : [...prev, ...body.items]));
  }, [itemId, query]);
  useEffect(() => { load(0); }, [load, refreshKey]);

  if (!page && !error) return null;
  if (page && page.total === 0) {
    return (
      <section className="rounded-lg border border-zinc-800 bg-zinc-900/40 px-4 py-3 text-xs text-zinc-500 flex items-center gap-2">
        <PackageOpen className="h-4 w-4 text-zinc-600" /> Nothing collected from this image yet. Files you collect in the disk explorer or extract with Analyse image are listed here.
      </section>
    );
  }

  const folderLink = (c: Collected) => `/cases/${caseId}/evidence?${c.folderId ? `folder=${c.folderId}&` : ""}item=${c.id}`;
  return (
    <section className="rounded-lg border border-zinc-800 bg-zinc-900/40">
      <div className="flex flex-wrap items-center gap-3 border-b border-zinc-800 px-4 py-2.5">
        <h2 className="text-sm text-zinc-200 flex items-center gap-2"><PackageOpen className="h-4 w-4 text-zinc-500" /> Collected from this image</h2>
        {page && <span className="text-xs text-zinc-500">{page.total.toLocaleString()} file{page.total === 1 ? "" : "s"} · {formatBytes(page.totalBytes)} in the Evidence Store</span>}
        <div className="ml-auto relative">
          <Search className="absolute left-2 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-600" />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter by name or path in the image"
            className="w-64 rounded-md border border-zinc-800 bg-zinc-950 py-1 pl-7 pr-2 text-xs text-zinc-200 placeholder:text-zinc-600 focus:border-zinc-600 focus:outline-none" />
        </div>
      </div>
      {error && <p className="px-4 py-2 text-xs text-red-400">{error}</p>}
      {page && query && page.matching === 0 && <p className="px-4 py-3 text-xs text-zinc-500">No collected file matches “{query}”.</p>}
      {items.length > 0 && (
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="text-left text-zinc-500">
              <tr className="border-b border-zinc-800">
                <th className="px-4 py-2 font-normal">Name</th>
                <th className="px-2 py-2 font-normal">From the image</th>
                <th className="px-2 py-2 font-normal">In the Evidence Store</th>
                <th className="px-2 py-2 font-normal text-right">Size</th>
                <th className="px-2 py-2 font-normal">SHA-256</th>
                <th className="px-2 py-2 font-normal">Collected</th>
                <th className="px-4 py-2" />
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/70">
              {items.map((c) => (
                <tr key={c.id} className="hover:bg-zinc-800/30">
                  <td className="px-4 py-1.5 max-w-[16rem]"><Link href={folderLink(c)} className="text-zinc-200 hover:text-teal-300 break-all">{c.name}</Link></td>
                  <td className="px-2 py-1.5 text-zinc-400 max-w-[20rem]">
                    <span className="break-all">{c.from.path ?? "—"}{c.from.stream ? `:${c.from.stream}` : ""}</span>
                    {c.from.volumeLabel && <span className="block text-[11px] text-zinc-600">{c.from.volumeLabel}</span>}
                  </td>
                  <td className="px-2 py-1.5 max-w-[16rem]"><Link href={`/cases/${caseId}/evidence${c.folderId ? `?folder=${c.folderId}` : ""}`} className="text-zinc-500 hover:text-zinc-300 inline-flex items-start gap-1 break-all"><FolderOpen className="h-3 w-3 mt-0.5 shrink-0" />{c.folderPath}</Link></td>
                  <td className="px-2 py-1.5 text-right text-zinc-400 whitespace-nowrap">{formatBytes(c.sizeBytes)}</td>
                  <td className="px-2 py-1.5 font-mono text-zinc-500" title={c.sha256 ?? undefined}>{c.sha256 ? `${c.sha256.slice(0, 12)}…` : c.hashStatus === "pending" ? "hashing…" : c.hashStatus}</td>
                  <td className="px-2 py-1.5 text-zinc-500 whitespace-nowrap">{new Date(c.createdAt).toLocaleString()}</td>
                  <td className="px-4 py-1.5 text-right"><a href={`/api/evidence/items/${c.id}/download`} title="Download" className="text-zinc-500 hover:text-zinc-200 inline-block"><Download className="h-3.5 w-3.5" /></a></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {page && items.length < page.matching && (
        <div className="border-t border-zinc-800 px-4 py-2 text-xs">
          <button onClick={() => load(items.length)} disabled={loading} className="text-teal-400 hover:text-teal-300 disabled:opacity-50 inline-flex items-center gap-1.5">
            {loading && <Loader2 className="h-3 w-3 animate-spin" />} Show more ({(page.matching - items.length).toLocaleString()} more)
          </button>
        </div>
      )}
    </section>
  );
}
