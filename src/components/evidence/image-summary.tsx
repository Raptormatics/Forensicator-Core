"use client";
/** Disk image section of an evidence item's panel: format, partitions and file systems, the
 *  hash and acquisition details stored in an E01, Verify image, and Open disk explorer. */
import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { FolderTree, Loader2, ScanSearch, ShieldAlert, ShieldCheck } from "lucide-react";
import { formatBytes } from "@/lib/evidence/client-upload";

export type ImageVolume = {
  id: string; offset: number; size: number; scheme: string; type: string | null; fs: string | null; fsDetail?: string | null;
  label: string | null; readable: boolean; error?: string; apfsVolumes?: { id: string; name: string; locked: boolean }[];
  windows?: boolean; shadowCopies?: ShadowCopy[];
};
export type ShadowCopy = { id: string; index: number; created: string | null; identifier: string; size: number };
export type ImageInfo = {
  format: string; mediaSize: number; partitionScheme: string; volumes: ImageVolume[]; segmentNames: string[];
  ewf?: { storedHashes: Record<string, string>; headers: Record<string, string>; bytesPerSector: number; segments: number };
};
export type ImageVerify = { status: "verified" | "mismatch" | "computed"; md5: string; sha1: string; sha256: string; stored: Record<string, string>; mismatched: string[]; at: string };

export const FORMAT_LABEL: Record<string, string> = { ewf: "EWF (E01)", raw: "Raw", vmdk: "VMDK", vhdi: "VHD/VHDX", qcow: "QCOW2" };
export const FS_LABEL: Record<string, string> = { ntfs: "NTFS", ext: "ext2/3/4", fat: "FAT", hfs: "HFS+", apfs: "APFS", bitlocker: "BitLocker" };
const HEADER_LABEL: Record<string, string> = {
  case_number: "Case number", evidence_number: "Evidence number", examiner_name: "Examiner", description: "Description", notes: "Notes",
  acquiry_date: "Acquired", acquiry_software: "Acquired with", acquiry_software_version: "Software version", acquiry_operating_system: "Acquired on OS", model: "Drive model", serial_number: "Drive serial",
};

export function volumeName(v: ImageVolume): string {
  return `${v.id === "whole" ? "Whole disk" : `Partition ${v.id.slice(1)}`}${v.label ? ` “${v.label}”` : ""}`;
}

/** onJobStarted: a verify or an analysis was queued (the page refreshes its Background work list). */
export function ImageSummary({ itemId, caseId, closed, hashed, onJobStarted }: { itemId: string; caseId: string; closed: boolean; hashed: boolean; onJobStarted?: () => void }) {
  const [info, setInfo] = useState<ImageInfo | null>(null);
  const [verify, setVerify] = useState<ImageVerify | null>(null);
  const [job, setJob] = useState<{ status: string; progressText: string | null } | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    const res = await fetch(`/api/evidence/items/${itemId}/image`);
    const body = await res.json().catch(() => ({}));
    if (!res.ok) { setError(body.error ?? "Could not read the image."); return; }
    setError(null); setInfo(body.info); setVerify(body.verify); setJob(body.verifyJob);
  }, [itemId]);
  useEffect(() => { if (hashed) load(); }, [load, hashed]);
  useEffect(() => {
    if (!job) return;
    const t = setInterval(load, 3000);
    return () => clearInterval(t);
  }, [job, load]);

  async function startVerify() {
    const res = await fetch(`/api/evidence/items/${itemId}/image`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ action: "verify" }) });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) { setError(body.error ?? "Could not start the verify."); return; }
    setJob(body.job);
    onJobStarted?.();
  }

  if (!hashed) return <p className="text-xs text-zinc-500">The disk explorer opens once the image is hashed.</p>;
  return (
    <div className="rounded-md border border-zinc-800 p-3 space-y-3">
      <div className="flex items-center justify-between">
        <p className="text-xs font-medium text-zinc-300">Disk image</p>
        {info && <Link href={`/cases/${caseId}/evidence/explore/${itemId}`} className="flex items-center gap-1.5 rounded-md bg-teal-600 px-2.5 py-1 text-xs text-white hover:bg-teal-500"><FolderTree className="h-3.5 w-3.5" /> Open disk explorer</Link>}
      </div>
      {error && <p className="text-xs text-red-400">{error}</p>}
      {!info && !error && <p className="text-xs text-zinc-500 flex items-center gap-2"><Loader2 className="h-3.5 w-3.5 animate-spin" /> Reading the image…</p>}
      {info && (
        <>
          <dl className="grid grid-cols-[110px_1fr] gap-x-3 gap-y-1 text-xs">
            <dt className="text-zinc-500">Format</dt><dd className="text-zinc-300">{FORMAT_LABEL[info.format] ?? info.format}{info.segmentNames.length > 1 ? ` · ${info.segmentNames.length} files (${info.segmentNames[0]} … ${info.segmentNames[info.segmentNames.length - 1]})` : ""}</dd>
            <dt className="text-zinc-500">Disk size</dt><dd className="text-zinc-300">{formatBytes(info.mediaSize)} ({info.mediaSize.toLocaleString()} bytes)</dd>
            <dt className="text-zinc-500">Partitions</dt><dd className="text-zinc-300">{info.partitionScheme === "none" ? "No partition table" : info.partitionScheme.toUpperCase()}</dd>
          </dl>
          <ul className="text-xs space-y-0.5">
            {info.volumes.map((v) => (
              <li key={v.id} className={v.readable ? "text-zinc-300" : "text-zinc-500"}>
                {volumeName(v)} · {v.fs ? (v.fsDetail ?? FS_LABEL[v.fs] ?? v.fs) : "unknown file system"} · {formatBytes(v.size)}{v.type ? ` · ${v.type}` : ""}
                {v.windows && <span className="text-sky-400"> · Windows</span>}
                {v.shadowCopies?.length ? <span className="text-zinc-400"> · {v.shadowCopies.length} shadow cop{v.shadowCopies.length === 1 ? "y" : "ies"}</span> : null}
                {v.error && <span className="text-amber-400"> — {v.error}</span>}
              </li>
            ))}
          </ul>
          {info.ewf && (
            <dl className="grid grid-cols-[110px_1fr] gap-x-3 gap-y-1 text-xs border-t border-zinc-800 pt-2">
              {Object.entries(info.ewf.headers).filter(([k]) => HEADER_LABEL[k]).map(([k, v]) => <FragmentRow key={k} label={HEADER_LABEL[k]} value={v} />)}
              {Object.entries(info.ewf.storedHashes).map(([k, v]) => <FragmentRow key={k} label={`Stored ${k.toUpperCase()}`} value={v} mono />)}
            </dl>
          )}
          {!closed && info.volumes.some((v) => v.windows) && <AnalysePanel itemId={itemId} volumes={info.volumes} onStarted={onJobStarted} />}
          <div className="border-t border-zinc-800 pt-2 text-xs space-y-1">
            {job ? (
              <p className="flex items-center gap-2 text-zinc-400"><Loader2 className="h-3.5 w-3.5 animate-spin" /> Verifying: reading the whole image{job.progressText ? ` (${job.progressText})` : ""}…</p>
            ) : verify ? (
              <>
                {verify.status === "verified" && <p className="flex items-center gap-1.5 text-teal-400"><ShieldCheck className="h-3.5 w-3.5" /> Image data matches the stored {Object.keys(verify.stored).map((k) => k.toUpperCase()).join(" and ")} ({new Date(verify.at).toLocaleString()})</p>}
                {verify.status === "mismatch" && <p className="flex items-center gap-1.5 text-red-400"><ShieldAlert className="h-3.5 w-3.5" /> Image data does NOT match the stored {verify.mismatched.map((k) => k.toUpperCase()).join(" and ")} ({new Date(verify.at).toLocaleString()})</p>}
                {verify.status === "computed" && <p className="text-zinc-400">Image data hashed {new Date(verify.at).toLocaleString()} (the image stores no hash to compare with).</p>}
                <p className="font-mono text-[11px] text-zinc-500 break-all">MD5 {verify.md5}<br />SHA-1 {verify.sha1}<br />SHA-256 {verify.sha256}</p>
              </>
            ) : (
              <p className="text-zinc-500">{info.ewf && Object.keys(info.ewf.storedHashes).length ? "The image data has not been checked against its stored hash yet." : "Hash the disk data (not the container file) to record it."}</p>
            )}
            {!closed && !job && (
              <button onClick={startVerify} className="text-teal-400 hover:text-teal-300">{info.ewf && Object.keys(info.ewf.storedHashes).length ? "Verify image" : "Hash image data"}</button>
            )}
          </div>
        </>
      )}
    </div>
  );
}

function FragmentRow({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return <><dt className="text-zinc-500">{label}</dt><dd className={`text-zinc-300 break-all ${mono ? "font-mono" : ""}`}>{value}</dd></>;
}

/** Analyse image: the Windows artifacts of one volume into Host Artifacts, event logs into Log Analysis. */
function AnalysePanel({ itemId, volumes, onStarted }: { itemId: string; volumes: ImageVolume[]; onStarted?: () => void }) {
  const windows = volumes.filter((v) => v.windows);
  const [volume, setVolume] = useState(windows[0]?.id ?? "");
  const [shadows, setShadows] = useState(true);
  const [hostname, setHostname] = useState("");
  const [state, setState] = useState<{ busy?: boolean; error?: string; started?: boolean }>({});
  const vol = volumes.find((v) => v.id === volume.split(".")[0]);
  const shadowCount = vol?.shadowCopies?.length ?? 0;
  const options = windows.flatMap((v) => [
    { id: v.id, label: `${volumeName(v)} (Windows)` },
    ...(v.shadowCopies ?? []).map((s) => ({ id: s.id, label: `  ${volumeName(v)}, shadow copy ${s.index}${s.created ? ` of ${new Date(s.created).toLocaleString()}` : ""}` })),
  ]);

  async function start() {
    setState({ busy: true });
    const res = await fetch(`/api/evidence/items/${itemId}/image/analyse`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ volume, includeShadowHives: shadows && !volume.includes(".s"), hostname: hostname.trim() || null }),
    });
    const body = await res.json().catch(() => ({}));
    setState(res.ok ? { started: true } : { error: body.error ?? "Could not start the analysis." });
    if (res.ok) onStarted?.();
  }

  return (
    <div className="border-t border-zinc-800 pt-2 text-xs space-y-2">
      <p className="flex items-center gap-1.5 text-zinc-300"><ScanSearch className="h-3.5 w-3.5 text-zinc-500" /> Analyse image</p>
      <p className="text-zinc-500">Copies the artifacts the Windows collector collects (registry hives, Prefetch, LNK and Jump Lists, $MFT, $UsnJrnl, SRUM, browser history, scheduled tasks, …) into the Evidence Store, then sends them to Host Artifacts as one collection and each event log to Log Analysis.</p>
      <select value={volume} onChange={(e) => setVolume(e.target.value)} className="w-full rounded border border-zinc-800 bg-zinc-900 px-2 py-1 text-zinc-200">
        {options.map((o) => <option key={o.id} value={o.id}>{o.label}</option>)}
      </select>
      {!volume.includes(".s") && shadowCount > 0 && (
        <label className="flex items-center gap-2 text-zinc-400"><input type="checkbox" checked={shadows} onChange={(e) => setShadows(e.target.checked)} />
          Also the registry hives of its {shadowCount} shadow cop{shadowCount === 1 ? "y" : "ies"} (as historical hives)</label>
      )}
      <input value={hostname} onChange={(e) => setHostname(e.target.value)} placeholder="Hostname (optional)" className="w-full rounded border border-zinc-800 bg-zinc-900 px-2 py-1 text-zinc-200" />
      <div className="flex items-center gap-3">
        <button disabled={state.busy || state.started || !volume} onClick={start} className="flex items-center gap-1.5 rounded-md bg-teal-600 px-3 py-1.5 text-white hover:bg-teal-500 disabled:opacity-50">
          {state.busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <ScanSearch className="h-3.5 w-3.5" />} Analyse
        </button>
        {state.started && <span className="text-teal-300">Started: follow it under Background work.</span>}
        {state.error && <span className="text-red-400">{state.error}</span>}
      </div>
    </div>
  );
}
