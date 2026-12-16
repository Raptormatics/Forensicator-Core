"use client";
/** One disk image: its partitions and file systems, Verify, Analyse image and the disk
 *  explorer, with the case's background work and the files collected from the image. The
 *  image itself lives in the case's Evidence Store. */
import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { ArrowLeft, FolderOpen, HardDrive, Link2, Loader2 } from "lucide-react";
import { formatBytes } from "@/lib/evidence/client-upload";
import { ImageSummary } from "@/components/evidence/image-summary";
import { EvidenceJobs } from "@/components/evidence/evidence-jobs";
import { CollectedFromImage } from "@/components/evidence/collected-from-image";

type Detail = {
  item: { id: string; name: string; caseId: string; folderId: string | null; sizeBytes: string; sha256: string | null; hashStatus: string; kind: string };
  storage: { kind: "stored"; source: string } | { kind: "linked"; location: string; path: string } | null;
  trail: { id: string; name: string }[];
  case: { id: string; closed: boolean };
};

export default function DiskImagePage() {
  const { itemId } = useParams<{ itemId: string }>();
  const [d, setD] = useState<Detail | null>(null);
  const [kase, setKase] = useState<{ caseSeq: number; title: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [jobsKey, setJobsKey] = useState(0);
  const [collectedKey, setCollectedKey] = useState(0);
  const jobEnded = useCallback(() => setCollectedKey((k) => k + 1), []);

  const load = useCallback(async () => {
    const res = await fetch(`/api/evidence/items/${itemId}`);
    const body = await res.json().catch(() => ({}));
    if (!res.ok) { setError(body.error ?? "Could not load the image."); return; }
    setD(body);
  }, [itemId]);
  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    if (!d?.item.caseId) return;
    fetch(`/api/cases/${d.item.caseId}`).then((r) => r.json()).then((b) => setKase(b.case ?? null)).catch(() => {});
  }, [d?.item.caseId]);
  // A linked image is hashed in the background before it can be explored.
  const hashing = d?.item.hashStatus === "pending";
  useEffect(() => {
    if (!hashing) return;
    const t = setInterval(load, 3000);
    return () => clearInterval(t);
  }, [hashing, load]);

  if (error) return <div className="mx-auto max-w-5xl space-y-3 px-4 py-8 sm:px-6 lg:px-8"><BackLink /><p className="text-sm text-red-400">{error}</p></div>;
  if (!d) return <p className="mx-auto max-w-5xl px-4 py-8 sm:px-6 lg:px-8 text-sm text-zinc-500 flex items-center gap-2"><Loader2 className="h-4 w-4 animate-spin" /> Loading…</p>;
  const it = d.item;
  const folderHref = `/cases/${it.caseId}/evidence${it.folderId ? `?folder=${it.folderId}` : ""}`;

  return (
    <div className="mx-auto w-full max-w-5xl space-y-4 px-4 py-8 sm:px-6 lg:px-8">
      <div>
        <BackLink />
        <h1 className="mt-3 text-2xl font-semibold text-zinc-50 flex items-center gap-2 break-all"><HardDrive className="h-5 w-5 text-zinc-500 shrink-0" /> {it.name}</h1>
        <p className="text-xs text-zinc-500 mt-0.5 flex flex-wrap items-center gap-x-2">
          {kase && <Link href={`/cases/${it.caseId}`} className="font-mono text-blue-400 hover:text-blue-300">CASE-{String(kase.caseSeq).padStart(4, "0")} · {kase.title}</Link>}
          <span>· {formatBytes(it.sizeBytes)}</span>
          {d.storage?.kind === "linked" && <span className="inline-flex items-center gap-1">· <Link2 className="h-3 w-3 text-sky-400" /> linked from {d.storage.location}: {d.storage.path}</span>}
          <Link href={folderHref} className="inline-flex items-center gap-1 text-teal-400 hover:text-teal-300"><FolderOpen className="h-3 w-3" /> In the Evidence Store: /{d.trail.map((t) => t.name).join("/")}</Link>
        </p>
      </div>
      {it.kind !== "disk_image"
        ? <p className="text-sm text-zinc-400">This Evidence Store item is not a disk image.</p>
        : <>
          {hashing && <p className="text-xs text-zinc-400 flex items-center gap-2"><Loader2 className="h-3.5 w-3.5 animate-spin" /> Hashing the image file. Exploring and analysing open when it is done.</p>}
          {it.hashStatus === "failed" && <p className="text-xs text-red-400">Hashing the image failed. Hash it again from its details in the <Link href={folderHref} className="underline">Evidence Store</Link>.</p>}
          <ImageSummary itemId={it.id} caseId={it.caseId} closed={d.case.closed} hashed={!!it.sha256} onJobStarted={() => setJobsKey((k) => k + 1)} />
          <EvidenceJobs caseId={it.caseId} refreshKey={jobsKey} onFinished={jobEnded} />
          <CollectedFromImage itemId={it.id} caseId={it.caseId} refreshKey={collectedKey} />
        </>}
    </div>
  );
}

function BackLink() {
  return <Link href="/disk-analysis" className="text-xs text-zinc-500 hover:text-zinc-300 inline-flex items-center gap-1"><ArrowLeft className="h-3 w-3" /> Disk Analysis</Link>;
}
