"use client";
/**
 * Disk Analysis: every disk image in the cases' Evidence Stores, with what each holds, its
 * verify result and latest analysis. Images live in the Evidence Store; this is the
 * analysis-centred view of them (see docs/design/evidence-store-and-disk-images.md).
 */
import { useEffect, useState } from "react";
import Link from "next/link";
import { FolderTree, HardDrive, Link2, Loader2, Plus, Search, ShieldAlert, ShieldCheck } from "lucide-react";
import { CaseBadge } from "@/components/cases/case-badge";
import { formatBytes } from "@/lib/evidence/client-upload";
import { FORMAT_LABEL, FS_LABEL, OS_LABEL } from "@/components/evidence/image-summary";

type Img = {
  id: string; caseId: string; name: string; sizeBytes: string; storage: string; hashStatus: string; createdAt: string;
  location: { name: string } | null; locationPath: string | null;
  case: { id: string; caseSeq: number; title: string; status: string; archivedAt: string | null };
  format: string | null; mediaSize: number | null; segments: number | null; fileSystems: string[]; windows: boolean; oses?: string[]; shadowCopies: number;
  verify: string | null;
  lastAnalysis: { id: string; status: string; finishedAt: string | null; error: string | null; result?: { files?: number; hostArtifacts?: { href?: string } } | null } | null;
  running: { kind: string; label: string; progressText: string | null }[];
};

export default function DiskAnalysisPage() {
  const [images, setImages] = useState<Img[] | null>(null);
  const [q, setQ] = useState("");
  useEffect(() => {
    const load = () => fetch("/api/disk-analysis/images").then((r) => r.json()).then((d) => setImages(d.images ?? [])).catch(() => setImages([]));
    load();
    const t = setInterval(load, 15000);
    return () => clearInterval(t);
  }, []);
  const shown = (images ?? []).filter((i) => !q.trim() || `${i.name} ${i.case.title} CASE-${String(i.case.caseSeq).padStart(4, "0")}`.toLowerCase().includes(q.toLowerCase()));

  return (
    <div className="min-h-screen">
      <section className="border-b border-zinc-800 bg-zinc-950/40">
        <div className="mx-auto flex w-full max-w-7xl flex-col gap-4 px-4 py-8 sm:px-6 lg:flex-row lg:items-end lg:justify-between lg:px-8">
          <div>
            <div className="flex items-center gap-2 text-sm text-teal-200"><HardDrive className="h-4 w-4" /> Forensicator</div>
            <h1 className="mt-3 text-3xl font-semibold tracking-normal text-zinc-50">Disk Analysis</h1>
            <p className="mt-2 max-w-2xl text-sm leading-6 text-zinc-400">Disk images in your cases&apos; Evidence Stores: E01, raw, VMDK, VHD/VHDX and QCOW2. Verify them against their stored hash, unlock BitLocker and LUKS volumes, explore their file systems, shadow copies and deleted files, and analyse Windows, Linux and macOS installations into Host Artifacts and Log Analysis.</p>
          </div>
          <Link href="/disk-analysis/add" className="flex items-center gap-2 self-start rounded-lg bg-teal-600 px-4 py-2.5 text-sm font-medium text-white hover:bg-teal-500 lg:self-auto"><Plus className="h-4 w-4" /> Add Image</Link>
        </div>
      </section>
      <div className="mx-auto w-full max-w-7xl space-y-4 px-4 py-6 sm:px-6 lg:px-8">
      <div className="flex items-center gap-2"><Search className="h-3.5 w-3.5 text-zinc-500" />
        <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter by image or case" className="w-72 rounded border border-zinc-800 bg-zinc-900 px-2 py-1 text-xs text-zinc-200" /></div>
      <div className="rounded-lg border border-zinc-800 overflow-hidden">
        <table className="w-full text-xs">
          <thead className="bg-zinc-900/60 text-zinc-500">
            <tr><th className="px-3 py-2 text-left font-normal">Image</th><th className="px-3 py-2 text-left font-normal">Case</th><th className="px-3 py-2 text-left font-normal">Format</th><th className="px-3 py-2 text-right font-normal">Disk size</th><th className="px-3 py-2 text-left font-normal">Contents</th><th className="px-3 py-2 text-left font-normal">Verified</th><th className="px-3 py-2 text-left font-normal">Analysis</th><th /></tr>
          </thead>
          <tbody className="divide-y divide-zinc-900">
            {images === null && <tr><td colSpan={8} className="px-3 py-8 text-center text-zinc-500"><Loader2 className="inline h-4 w-4 animate-spin" /></td></tr>}
            {images && shown.length === 0 && (
              <tr><td colSpan={8} className="px-3 py-10 text-center text-zinc-500">
                {images.length ? "Nothing matches the filter." : <>No disk images yet. <Link href="/disk-analysis/add" className="text-teal-400 hover:text-teal-300">Add one</Link> by uploading it, linking it from an evidence location, or from a case&apos;s Evidence Store.</>}
              </td></tr>
            )}
            {shown.map((i) => (
              <tr key={i.id} className="hover:bg-zinc-900/60">
                <td className="px-3 py-2">
                  <Link href={`/disk-analysis/${i.id}`} className="flex items-center gap-2 text-zinc-200 hover:text-white"><HardDrive className="h-3.5 w-3.5 text-zinc-500" />{i.name}
                    {i.storage === "linked" && <span title={`Linked from ${i.location?.name ?? "a removed location"}: ${i.locationPath}`}><Link2 className="h-3 w-3 text-sky-400" /></span>}</Link>
                  {i.hashStatus === "pending" && <span className="text-zinc-500 inline-flex items-center gap-1"><Loader2 className="h-3 w-3 animate-spin" /> hashing</span>}
                </td>
                <td className="px-3 py-2"><CaseBadge kase={i.case} showTitle /></td>
                <td className="px-3 py-2 text-zinc-400">{i.format ? `${FORMAT_LABEL[i.format] ?? i.format}${i.segments && i.segments > 1 ? ` · ${i.segments} files` : ""}` : "—"}</td>
                <td className="px-3 py-2 text-right text-zinc-400">{i.mediaSize ? formatBytes(i.mediaSize) : formatBytes(i.sizeBytes)}</td>
                <td className="px-3 py-2 text-zinc-400">{i.fileSystems.map((f) => FS_LABEL[f] ?? f).join(", ") || "—"}{(i.oses ?? (i.windows ? ["windows"] : [])).map((o) => <span key={o} className="text-sky-400"> · {OS_LABEL[o] ?? o}</span>)}{i.shadowCopies ? ` · ${i.shadowCopies} shadow cop${i.shadowCopies === 1 ? "y" : "ies"}` : ""}</td>
                <td className="px-3 py-2">{i.verify === "verified" ? <span className="inline-flex items-center gap-1 text-teal-400"><ShieldCheck className="h-3 w-3" />verified</span> : i.verify === "mismatch" ? <span className="inline-flex items-center gap-1 text-red-400"><ShieldAlert className="h-3 w-3" />mismatch</span> : i.verify === "computed" ? <span className="text-zinc-400">hashed</span> : <span className="text-zinc-600">—</span>}</td>
                <td className="px-3 py-2 text-zinc-400">
                  {i.running.length ? <span className="inline-flex items-center gap-1 text-zinc-300"><Loader2 className="h-3 w-3 animate-spin" />{i.running[0].kind === "analyse_image" ? "analysing" : i.running[0].kind === "verify_image" ? "verifying" : "hashing"}{i.running[0].progressText ? ` (${i.running[0].progressText})` : ""}</span>
                    : i.lastAnalysis?.status === "done" && i.lastAnalysis.result?.hostArtifacts?.href ? <Link href={i.lastAnalysis.result.hostArtifacts.href} className="text-teal-400 hover:text-teal-300">{i.lastAnalysis.result.files} files → Host Artifacts</Link>
                    : i.lastAnalysis?.status === "failed" ? <span className="text-red-400" title={i.lastAnalysis.error ?? ""}>failed</span> : <span className="text-zinc-600">—</span>}
                </td>
                <td className="px-3 py-2 text-right whitespace-nowrap">
                  {i.hashStatus !== "pending" && i.hashStatus !== "failed" && <Link href={`/disk-analysis/${i.id}/explore`} title="Open disk explorer" className="text-zinc-400 hover:text-zinc-100 inline-block"><FolderTree className="h-3.5 w-3.5" /></Link>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      </div>
    </div>
  );
}
