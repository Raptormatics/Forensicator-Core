"use client";
/**
 * Disk Analysis > Add Image: into a case's Evidence Store, by uploading the image files (all
 * segments of a split image), linking or copying them from an evidence location, or picking
 * an image already in the store. Then on to the image's page.
 */
import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { ArrowLeft, HardDrive, Link2, Loader2, Search, Upload } from "lucide-react";
import { formatCaseNumber } from "@/lib/cases/case-number";
import { EvidencePicker } from "@/components/evidence/evidence-picker";
import { LocationPicker } from "@/components/evidence/location-picker";
import { formatBytes, uploadToStore, uploadsPath } from "@/lib/evidence/client-upload";

type CaseOption = { id: string; caseSeq: number; title: string; status: string };
type Source = "upload" | "location" | "store";

const IMAGE_EXT = /\.(e01|ex01|e\d{2}|e[a-z]{2}|s01|dd|img|raw|bin|\d{3}|vmdk|vhd|vhdx|qcow2?)$/i;
const FIRST_SEGMENT = /\.(e01|ex01|s01|001)$/i;

export default function AddDiskImagePage() {
  const router = useRouter();
  const [cases, setCases] = useState<CaseOption[]>([]);
  const [q, setQ] = useState("");
  const [kase, setKase] = useState<CaseOption | null>(null);
  const [source, setSource] = useState<Source>("upload");
  const [files, setFiles] = useState<File[]>([]);
  const [progress, setProgress] = useState<{ file: string; pct: number; n: number } | null>(null);
  const [picker, setPicker] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const abort = useRef<AbortController | null>(null);

  useEffect(() => {
    fetch("/api/cases").then((r) => r.json()).then((d) => setCases((d.cases ?? []).filter((c: CaseOption) => c.status !== "closed"))).catch(() => {});
  }, []);
  const shown = cases.filter((c) => !q.trim() || `${c.title} ${formatCaseNumber(c.caseSeq)}`.toLowerCase().includes(q.toLowerCase()));

  async function upload() {
    if (!kase || files.length === 0) return;
    setError(null);
    const controller = new AbortController();
    abort.current = controller;
    // All files of one image in one folder, so its segments are found next to each other.
    const dir = uploadsPath("Disk Analysis", "x").replace(/\/x$/, "");
    const ids: { id: string; name: string }[] = [];
    try {
      for (const [n, f] of files.entries()) {
        setProgress({ file: f.name, pct: 0, n });
        const id = await uploadToStore(kase.id, f, `${dir}/${f.name}`, (p) => setProgress({ file: f.name, pct: p.total ? Math.round((p.sent / p.total) * 100) : 100, n }), controller.signal);
        ids.push({ id, name: f.name });
      }
      const first = ids.find((i) => FIRST_SEGMENT.test(i.name)) ?? ids.find((i) => IMAGE_EXT.test(i.name)) ?? ids[0];
      router.push(`/disk-analysis/${first.id}`);
    } catch (e) {
      setProgress(null);
      if (!controller.signal.aborted) setError(e instanceof Error ? e.message : "Upload failed.");
    }
  }

  const tab = (s: Source, label: string) => (
    <button onClick={() => { setSource(s); setError(null); }} className={`rounded-md border px-3 py-1.5 text-xs ${source === s ? "border-teal-700 bg-teal-900/30 text-teal-300" : "border-zinc-800 text-zinc-400 hover:text-zinc-200"}`}>{label}</button>
  );

  return (
    <div className="mx-auto w-full max-w-3xl space-y-5 px-4 py-8 sm:px-6 lg:px-8">
      <div>
        <Link href="/disk-analysis" className="text-xs text-zinc-500 hover:text-zinc-300 inline-flex items-center gap-1"><ArrowLeft className="h-3 w-3" /> Disk Analysis</Link>
        <h1 className="mt-3 text-2xl font-semibold text-zinc-50 flex items-center gap-2"><HardDrive className="h-5 w-5 text-zinc-500" /> Add a disk image</h1>
        <p className="text-xs text-zinc-500 mt-0.5">E01 (with all its segments), raw/dd or split raw (.001, .002, …), VMDK, VHD/VHDX or QCOW2. The image goes into the case&apos;s Evidence Store, hashed and with a chain of custody.</p>
      </div>

      {!kase ? (
        <section className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-4 space-y-3">
          <p className="text-sm text-zinc-200">1. Select a case</p>
          <div className="flex items-center gap-2"><Search className="h-3.5 w-3.5 text-zinc-500" />
            <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter by case title or number…" className="flex-1 rounded border border-zinc-800 bg-zinc-900 px-2 py-1.5 text-xs text-zinc-200" /></div>
          <div className="max-h-80 overflow-auto divide-y divide-zinc-800 rounded border border-zinc-800">
            {shown.map((c) => (
              <button key={c.id} onClick={() => setKase(c)} className="w-full text-left px-3 py-2 text-xs hover:bg-zinc-800/60">
                <span className="font-mono text-zinc-500">{formatCaseNumber(c.caseSeq)}</span> <span className="text-zinc-200">{c.title}</span>
              </button>
            ))}
            {shown.length === 0 && <p className="px-3 py-4 text-xs text-zinc-500">No open case matches. <Link href="/cases" className="text-teal-400">Create one on the Cases page.</Link></p>}
          </div>
        </section>
      ) : (
        <section className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-4 space-y-4">
          <div className="flex items-center justify-between text-xs">
            <span className="text-zinc-400">Case: <span className="font-mono text-zinc-500">{formatCaseNumber(kase.caseSeq)}</span> <span className="text-zinc-200">{kase.title}</span></span>
            {!progress && <button onClick={() => { setKase(null); setFiles([]); }} className="text-zinc-500 hover:text-zinc-300">Change</button>}
          </div>
          <div className="flex gap-2">{tab("upload", "Upload image files")}{tab("location", "From an evidence location")}{tab("store", "From the Evidence Store")}</div>

          {source === "upload" && (
            <div className="space-y-3">
              <label className="block rounded-lg border-2 border-dashed border-zinc-700 p-6 text-center text-xs text-zinc-400 hover:border-zinc-500 cursor-pointer">
                <Upload className="mx-auto mb-2 h-5 w-5 text-zinc-500" />
                Choose the image file, or every segment of a split image (E01, E02, … or .001, .002, …)
                <input type="file" multiple className="hidden" disabled={!!progress} onChange={(e) => setFiles(Array.from(e.target.files ?? []))} />
              </label>
              {files.length > 0 && (
                <ul className="text-xs text-zinc-300 space-y-0.5">
                  {files.map((f) => <li key={f.name} className="flex justify-between"><span>{f.name}{!IMAGE_EXT.test(f.name) && <span className="text-amber-400"> (not a disk image extension)</span>}</span><span className="text-zinc-500">{formatBytes(f.size)}</span></li>)}
                </ul>
              )}
              <p className="text-[11px] text-zinc-500">Uploads resume if the connection drops; for very large images, an evidence location avoids uploading at all.</p>
              {progress ? (
                <div className="space-y-1 text-xs">
                  <p className="text-zinc-300 flex items-center gap-2"><Loader2 className="h-3.5 w-3.5 animate-spin" /> {progress.file} ({progress.n + 1} of {files.length}) — {progress.pct}%</p>
                  <div className="h-1 rounded bg-zinc-800"><div className="h-1 rounded bg-teal-500" style={{ width: `${progress.pct}%` }} /></div>
                  <button onClick={() => abort.current?.abort()} className="text-zinc-500 hover:text-zinc-300">Cancel</button>
                </div>
              ) : (
                <button disabled={files.length === 0} onClick={upload} className="flex items-center gap-1.5 rounded-md bg-teal-600 px-3 py-1.5 text-xs text-white hover:bg-teal-500 disabled:opacity-50"><Upload className="h-3.5 w-3.5" /> Upload</button>
              )}
            </div>
          )}

          {source === "location" && (
            <div className="space-y-2 text-xs text-zinc-400">
              <p>Link an image where it is (nothing is copied or counted in the quota) or copy it into the store. Select the image&apos;s folder to bring all its segments.</p>
              <button onClick={() => setPicker(true)} className="flex items-center gap-1.5 rounded-md bg-teal-600 px-3 py-1.5 text-white hover:bg-teal-500"><Link2 className="h-3.5 w-3.5" /> Browse evidence locations</button>
            </div>
          )}
          {picker && (
            <LocationPicker caseId={kase.id} folderId={null} folderLabel="the case's Evidence Store" onClose={() => setPicker(false)}
              onAdded={(_msg, result) => {
                setPicker(false);
                const imgs = (result.items ?? []).filter((i) => i.kind === "disk_image");
                const first = imgs.find((i) => FIRST_SEGMENT.test(i.name)) ?? imgs[0];
                router.push(first ? `/disk-analysis/${first.id}` : "/disk-analysis");
              }} />
          )}

          {source === "store" && (
            <EvidencePicker caseId={kase.id} mode="file"
              onPickFile={(it) => router.push(`/disk-analysis/${it.id}`)}
              reject={(it) => (it.kind !== "disk_image" ? "Not a disk image" : null)} />
          )}
          {error && <p className="text-xs text-red-400">{error}</p>}
        </section>
      )}
    </div>
  );
}
