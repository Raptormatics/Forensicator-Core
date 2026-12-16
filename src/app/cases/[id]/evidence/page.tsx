"use client";
/**
 * A case's Evidence Store: folders of evidence files with hashes and chain of custody.
 * See docs/design/evidence-store-and-disk-images.md. Closed cases are browse/preview only.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { useParams, useRouter, useSearchParams } from "next/navigation";
import {
  ArrowLeft, ArrowRight, ChevronRight, FileSearch, Cpu, Download, Eye, File as FileIcon, FileArchive, FileText, Folder, FolderInput, FolderPlus,
  FolderUp, HardDrive, Link2, Loader2, Lock, Network, Pencil, RefreshCw, ScrollText, ShieldAlert, ShieldCheck, Trash2, Upload, X,
} from "lucide-react";
import { EvidenceJobs } from "@/components/evidence/evidence-jobs";
import { LocationPicker } from "@/components/evidence/location-picker";
import { ImageSummary } from "@/components/evidence/image-summary";
import { cancelUpload, formatBytes, sendFile, sendFolder, sendItem, startUpload, UploadError } from "@/lib/evidence/client-upload";
import { ALLOWED_EXTENSIONS_BY_OS } from "@/lib/ram-analysis/upload-shared";

type FolderRow = { id: string; name: string; createdAt: string; items: number; folders: number };
type ItemRow = {
  id: string; name: string; kind: string; sizeBytes: string; sha256: string | null; md5: string | null; sha1: string | null;
  hashStatus: string; createdAt: string; addedBy: string | null; notes: string | null;
  storage: string; locationPath: string | null; location: { name: string } | null; derivedFromId: string | null;
};
type PendingUpload = { id: string; filename: string; relativePath: string | null; totalBytes: string; receivedBytes: string; expiresAt: string };
type Listing = {
  case: { id: string; caseSeq: number; title: string; closed: boolean };
  folder: { id: string; name: string; parentId: string | null } | null;
  trail: { id: string; name: string }[];
  folders: FolderRow[];
  items: ItemRow[];
  uploads: PendingUpload[];
  caseTotals: { items: number; bytes: string };
  quota: { quotaBytes: string | null; usedBytes: string; storedBytes: string; uploadingBytes: string };
};
type Job = {
  key: string; file: File; relativePath: string | null; expectedHash: string; folderId: string | null;
  status: "pending" | "uploading" | "done" | "error" | "cancelled"; sent: number; error?: string;
  uploadId?: string; resumeOf?: string; controller?: AbortController;
};

const KIND_ICON: Record<string, typeof FileIcon> = {
  disk_image: HardDrive, memory_image: Cpu, pcap: Network, evtx: ScrollText, archive: FileArchive, document: FileText,
};
const KIND_LABEL: Record<string, string> = {
  disk_image: "Disk image", memory_image: "Memory image", pcap: "Network capture", evtx: "Event log", archive: "Archive", document: "Document", file: "File",
};

function caseNumber(seq: number) { return `CASE-${String(seq).padStart(4, "0")}`; }

function HashBadge({ status }: { status: string }) {
  if (status === "verified") return <span className="inline-flex items-center gap-1 text-[11px] text-teal-400"><ShieldCheck className="h-3 w-3" />verified</span>;
  if (status === "mismatch") return <span className="inline-flex items-center gap-1 text-[11px] text-red-400"><ShieldAlert className="h-3 w-3" />hash mismatch</span>;
  if (status === "pending") return <span className="inline-flex items-center gap-1 text-[11px] text-zinc-500"><Loader2 className="h-3 w-3 animate-spin" />hashing</span>;
  if (status === "failed") return <span className="inline-flex items-center gap-1 text-[11px] text-red-400"><ShieldAlert className="h-3 w-3" />hashing failed</span>;
  return null;
}

export default function EvidenceStorePage() {
  const { id: caseId } = useParams<{ id: string }>();
  const search = useSearchParams();
  const router = useRouter();
  const folderId = search.get("folder");

  const [data, setData] = useState<Listing | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [jobs, setJobs] = useState<Job[]>([]);
  const [newFolder, setNewFolder] = useState<string | null>(null);
  // ?item=<id> opens an item's details (links from a final report to its stored exports).
  const [selected, setSelected] = useState<string | null>(search.get("item"));
  const [dragging, setDragging] = useState(false);
  const fileInput = useRef<HTMLInputElement>(null);
  const folderInput = useRef<HTMLInputElement>(null);
  const resumeInput = useRef<HTMLInputElement>(null);
  const resumeTarget = useRef<PendingUpload | null>(null);
  const running = useRef(false);
  const jobsRef = useRef<Job[]>([]);
  useEffect(() => { jobsRef.current = jobs; }, [jobs]);

  const load = useCallback(async () => {
    const res = await fetch(`/api/cases/${caseId}/evidence${folderId ? `?folderId=${folderId}` : ""}`);
    const body = await res.json().catch(() => ({}));
    if (!res.ok) { setError(body.error ?? `Could not load the Evidence Store (HTTP ${res.status}).`); return; }
    setError(null);
    setData(body);
  }, [caseId, folderId]);

  useEffect(() => { load(); }, [load]);

  const closed = data?.case.closed ?? false;
  const openFolder = (id: string | null) => router.push(`/cases/${caseId}/evidence${id ? `?folder=${id}` : ""}`);

  function enqueue(files: File[], fromFolderPicker: boolean) {
    if (closed || files.length === 0) return;
    setJobs((prev) => [
      ...prev.filter((j) => j.status !== "done" && j.status !== "cancelled"),
      ...files.map((f, i) => ({
        key: `${Date.now()}-${i}-${f.name}`, file: f, folderId,
        relativePath: fromFolderPicker && f.webkitRelativePath ? f.webkitRelativePath : null,
        expectedHash: "", status: "pending" as const, sent: 0,
      })),
    ]);
  }

  const update = (key: string, patch: Partial<Job>) => setJobs((prev) => prev.map((j) => (j.key === key ? { ...j, ...patch } : j)));

  async function runQueue() {
    if (running.current) return;
    running.current = true;
    const taken = new Set<string>();
    try {
      for (;;) {
        // jobsRef lags one render behind setJobs, so remember what this run already took.
        await new Promise((r) => setTimeout(r, 50));
        const next = jobsRef.current.find((j) => j.status === "pending" && !taken.has(j.key));
        if (!next) break;
        taken.add(next.key);
        const controller = new AbortController();
        update(next.key, { status: "uploading", controller, error: undefined });
        try {
          let uploadId = next.resumeOf ?? next.uploadId;
          let chunkSize = 40 * 1024 * 1024;
          if (!uploadId) {
            const started = await startUpload(caseId, next.file, { folderId: next.folderId, relativePath: next.relativePath, expectedHash: next.expectedHash.trim() || null });
            uploadId = started.uploadId;
            chunkSize = started.chunkSize;
            update(next.key, { uploadId });
          }
          await sendFile(uploadId, next.file, chunkSize, (p) => update(next.key, { sent: p.sent }), controller.signal);
          update(next.key, { status: "done", sent: next.file.size });
          load();
        } catch (e) {
          const cancelled = controller.signal.aborted;
          update(next.key, { status: cancelled ? "cancelled" : "error", error: cancelled ? undefined : (e as Error).message });
          if (e instanceof UploadError && !e.fatal) load();
        }
      }
    } finally {
      running.current = false;
      load();
    }
  }

  async function cancelJob(job: Job) {
    job.controller?.abort();
    if (job.uploadId) await cancelUpload(job.uploadId);
    update(job.key, { status: "cancelled" });
    load();
  }

  function retryJob(job: Job) {
    update(job.key, { status: "pending", error: undefined });
    setTimeout(runQueue, 0);
  }

  function pickResume(u: PendingUpload) {
    resumeTarget.current = u;
    resumeInput.current?.click();
  }

  function onResumeFile(f: File | undefined) {
    const u = resumeTarget.current;
    resumeTarget.current = null;
    if (!f || !u) return;
    if (f.name !== u.filename || String(f.size) !== u.totalBytes) {
      alert(`That is not the same file: the upload expects "${u.filename}" of ${formatBytes(u.totalBytes)}.`);
      return;
    }
    setJobs((prev) => [...prev, { key: `resume-${u.id}`, file: f, folderId, relativePath: u.relativePath, expectedHash: "", status: "pending", sent: Number(u.receivedBytes), resumeOf: u.id, uploadId: u.id }]);
    setTimeout(runQueue, 0);
  }

  async function discardPending(u: PendingUpload) {
    if (!confirm(`Discard the unfinished upload of "${u.filename}"? The ${formatBytes(u.receivedBytes)} received so far are deleted.`)) return;
    await cancelUpload(u.id);
    load();
  }

  const [sent, setSent] = useState<{ href: string; label: string; detail?: string } | null>(null);
  const [picker, setPicker] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [jobsKey, setJobsKey] = useState(0);

  async function sendThisFolder() {
    const where = data?.trail.length ? "/" + data.trail.map((t) => t.name).join("/") : "the whole Evidence Store";
    const hostname = prompt(`Send the collector output in ${where} to Host Artifacts.\n\nHostname of the collected machine (optional):`, data?.trail.length ? data.trail[0].name : "");
    if (hostname === null) return;
    try {
      const r = await sendFolder(caseId, folderId, { hostname: hostname.trim() || undefined });
      setSent({ href: r.href, label: r.target === "host_artifacts" ? "Host Artifacts collection created" : "Logs sent to Log Analysis", detail: r.detail });
    } catch (e) {
      alert((e as Error).message);
    }
  }

  async function createFolder() {
    const name = (newFolder ?? "").trim();
    if (!name) return;
    const res = await fetch(`/api/cases/${caseId}/evidence/folders`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ name, parentId: folderId }) });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) { alert(body.error ?? "Could not create the folder."); return; }
    setNewFolder(null);
    load();
  }

  async function renameFolder(f: FolderRow) {
    const name = prompt("Rename folder", f.name);
    if (!name || name === f.name) return;
    const res = await fetch(`/api/evidence/folders/${f.id}`, { method: "PATCH", headers: { "content-type": "application/json" }, body: JSON.stringify({ name }) });
    if (!res.ok) alert((await res.json().catch(() => ({}))).error ?? "Could not rename the folder.");
    load();
  }

  async function deleteFolder(f: FolderRow) {
    if (!confirm(`Delete the empty folder "${f.name}"?`)) return;
    const res = await fetch(`/api/evidence/folders/${f.id}`, { method: "DELETE" });
    if (!res.ok) alert((await res.json().catch(() => ({}))).error ?? "Could not delete the folder.");
    load();
  }

  const pendingJobs = jobs.filter((j) => j.status === "pending");
  const activeJobs = jobs.filter((j) => j.status !== "pending");
  const quota = data?.quota;
  const quotaPct = quota && quota.quotaBytes ? Math.min(100, (Number(quota.usedBytes) / Math.max(1, Number(quota.quotaBytes))) * 100) : 0;

  if (error) {
    return (
      <div className="p-6 space-y-3">
        <Link href={`/cases/${caseId}`} className="text-xs text-zinc-500 hover:text-zinc-300 inline-flex items-center gap-1"><ArrowLeft className="h-3 w-3" /> Back to case</Link>
        <p className="text-sm text-red-400">{error}</p>
      </div>
    );
  }
  if (!data) return <div className="p-6 text-sm text-zinc-500 flex items-center gap-2"><Loader2 className="h-4 w-4 animate-spin" /> Loading evidence…</div>;

  return (
    <div
      className="p-6 space-y-4"
      onDragOver={(e) => { if (!closed) { e.preventDefault(); setDragging(true); } }}
      onDragLeave={(e) => { if (e.currentTarget === e.target) setDragging(false); }}
      onDrop={(e) => { e.preventDefault(); setDragging(false); enqueue(Array.from(e.dataTransfer.files), false); }}
    >
      <div className="flex items-start justify-between gap-4">
        <div>
          <Link href={`/cases/${caseId}`} className="text-xs text-zinc-500 hover:text-zinc-300 inline-flex items-center gap-1"><ArrowLeft className="h-3 w-3" /> {caseNumber(data.case.caseSeq)} {data.case.title}</Link>
          <h1 className="text-lg font-semibold text-zinc-100 mt-1 flex items-center gap-2"><HardDrive className="h-5 w-5 text-zinc-500" /> Evidence Store</h1>
          <p className="text-xs text-zinc-500 mt-0.5">
            {data.caseTotals.items} item{data.caseTotals.items === 1 ? "" : "s"} · {formatBytes(data.caseTotals.bytes)} in this case. Every file is hashed (SHA-256, SHA-1, MD5) on arrival and every action on it is logged.
          </p>
        </div>
        {quota && (
          <div className="w-64 text-xs text-zinc-500">
            <div className="flex justify-between"><span>Organization quota</span><span>{formatBytes(quota.usedBytes)} / {quota.quotaBytes ? formatBytes(quota.quotaBytes) : "unlimited"}</span></div>
            {quota.quotaBytes && <div className="mt-1 h-1.5 rounded bg-zinc-800"><div className={`h-1.5 rounded ${quotaPct > 90 ? "bg-red-500" : quotaPct > 75 ? "bg-amber-500" : "bg-teal-500"}`} style={{ width: `${quotaPct}%` }} /></div>}
          </div>
        )}
      </div>

      {closed && (
        <div className="rounded-md border border-zinc-800 bg-zinc-900/60 px-3 py-2 text-xs text-zinc-400 flex items-center gap-2">
          <Lock className="h-3.5 w-3.5" /> This case is closed: evidence can be browsed, previewed and downloaded, but not added, moved or deleted. Reopen the case to change it.
        </div>
      )}

      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <nav className="flex items-center gap-1 text-sm">
          <button onClick={() => openFolder(null)} className={`hover:text-zinc-100 ${data.trail.length ? "text-zinc-400" : "text-zinc-100 font-medium"}`}>Evidence</button>
          {data.trail.map((t, i) => (
            <span key={t.id} className="flex items-center gap-1">
              <ChevronRight className="h-3.5 w-3.5 text-zinc-600" />
              <button onClick={() => openFolder(t.id)} className={i === data.trail.length - 1 ? "text-zinc-100 font-medium" : "text-zinc-400 hover:text-zinc-100"}>{t.name}</button>
            </span>
          ))}
        </nav>
        {!closed && (
          <div className="flex items-center gap-2">
            <button onClick={sendThisFolder} title="Send the collector output in this folder to Host Artifacts" className="flex items-center gap-1.5 rounded-md border border-zinc-800 px-2.5 py-1.5 text-xs text-zinc-300 hover:border-zinc-600"><FileSearch className="h-3.5 w-3.5" /> Send folder to Host Artifacts</button>
            <button onClick={() => setNewFolder("")} className="flex items-center gap-1.5 rounded-md border border-zinc-800 px-2.5 py-1.5 text-xs text-zinc-300 hover:border-zinc-600"><FolderPlus className="h-3.5 w-3.5" /> New folder</button>
            <button onClick={() => setPicker(true)} title="Link or copy files from a server directory an administrator registered" className="flex items-center gap-1.5 rounded-md border border-zinc-800 px-2.5 py-1.5 text-xs text-zinc-300 hover:border-zinc-600"><Link2 className="h-3.5 w-3.5" /> Add from location</button>
            <button onClick={() => folderInput.current?.click()} className="flex items-center gap-1.5 rounded-md border border-zinc-800 px-2.5 py-1.5 text-xs text-zinc-300 hover:border-zinc-600"><FolderUp className="h-3.5 w-3.5" /> Upload folder</button>
            <button onClick={() => fileInput.current?.click()} className="flex items-center gap-1.5 rounded-md bg-teal-600 px-2.5 py-1.5 text-xs text-white hover:bg-teal-500"><Upload className="h-3.5 w-3.5" /> Upload files</button>
          </div>
        )}
        <input ref={fileInput} type="file" multiple className="hidden" onChange={(e) => { enqueue(Array.from(e.target.files ?? []), false); e.target.value = ""; }} />
        <input ref={folderInput} type="file" multiple className="hidden" {...({ webkitdirectory: "" } as Record<string, string>)} onChange={(e) => { enqueue(Array.from(e.target.files ?? []), true); e.target.value = ""; }} />
        <input ref={resumeInput} type="file" className="hidden" onChange={(e) => { onResumeFile(e.target.files?.[0]); e.target.value = ""; }} />
      </div>

      {sent && (
        <div className="rounded-md border border-teal-800 bg-teal-950/30 px-3 py-2 text-xs text-teal-200 flex items-center gap-3">
          <span>{sent.label}{sent.detail ? ` — ${sent.detail}` : ""}.</span>
          <Link href={sent.href} className="inline-flex items-center gap-1 text-teal-300 hover:text-teal-200">Open <ArrowRight className="h-3 w-3" /></Link>
          <button onClick={() => setSent(null)} className="ml-auto text-teal-500 hover:text-teal-300"><X className="h-3.5 w-3.5" /></button>
        </div>
      )}

      {notice && (
        <div className="rounded-md border border-teal-800 bg-teal-950/30 px-3 py-2 text-xs text-teal-200 flex items-center gap-3">
          <span>{notice}</span>
          <button onClick={() => setNotice(null)} className="ml-auto text-teal-500 hover:text-teal-300"><X className="h-3.5 w-3.5" /></button>
        </div>
      )}

      <EvidenceJobs caseId={caseId} refreshKey={jobsKey} onFinished={load} />

      {picker && (
        <LocationPicker caseId={caseId} folderId={folderId}
          folderLabel={data.trail.length ? "/" + data.trail.map((t) => t.name).join("/") : "the Evidence Store's top folder"}
          onClose={() => setPicker(false)}
          onAdded={(msg) => { setPicker(false); setNotice(msg); setJobsKey((k) => k + 1); load(); }} />
      )}

      {dragging && !closed && (
        <div className="rounded-xl border-2 border-dashed border-teal-700 bg-teal-950/20 p-8 text-center text-sm text-teal-300">Drop files to add them to this folder</div>
      )}

      {/* Files waiting to start: optional expected hashes */}
      {pendingJobs.length > 0 && !running.current && (
        <section className="rounded-xl border border-zinc-800 bg-zinc-900 p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-zinc-300">{pendingJobs.length} file{pendingJobs.length === 1 ? "" : "s"} ready to upload ({formatBytes(pendingJobs.reduce((s, j) => s + j.file.size, 0))})</h2>
            <div className="flex gap-2">
              <button onClick={() => setJobs((p) => p.filter((j) => j.status !== "pending"))} className="rounded-md border border-zinc-800 px-2.5 py-1.5 text-xs text-zinc-400 hover:text-zinc-200">Clear</button>
              <button onClick={runQueue} className="flex items-center gap-1.5 rounded-md bg-teal-600 px-3 py-1.5 text-xs text-white hover:bg-teal-500"><Upload className="h-3.5 w-3.5" /> Start upload</button>
            </div>
          </div>
          <p className="text-xs text-zinc-500">Optional: paste the hash from the acquisition log (MD5, SHA-1 or SHA-256) and Forensicator checks the file against it when it arrives.</p>
          <div className="max-h-64 overflow-auto divide-y divide-zinc-800">
            {pendingJobs.map((j) => (
              <div key={j.key} className="flex items-center gap-3 py-1.5 text-xs">
                <span className="flex-1 truncate text-zinc-300" title={j.relativePath ?? j.file.name}>{j.relativePath ?? j.file.name}</span>
                <span className="w-20 text-right text-zinc-500">{formatBytes(j.file.size)}</span>
                <input value={j.expectedHash} onChange={(e) => update(j.key, { expectedHash: e.target.value })} placeholder="Expected hash (optional)"
                  className="w-80 rounded border border-zinc-800 bg-zinc-950 px-2 py-1 font-mono text-[11px] text-zinc-300 placeholder:text-zinc-600" />
                <button onClick={() => setJobs((p) => p.filter((x) => x.key !== j.key))} className="text-zinc-600 hover:text-zinc-300"><X className="h-3.5 w-3.5" /></button>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Upload progress */}
      {(activeJobs.length > 0 || data.uploads.length > 0) && (
        <section className="rounded-xl border border-zinc-800 bg-zinc-900 p-4 space-y-2">
          <h2 className="text-sm font-semibold text-zinc-300">Uploads</h2>
          {activeJobs.map((j) => {
            const pct = j.file.size ? (j.sent / j.file.size) * 100 : 100;
            return (
              <div key={j.key} className="text-xs">
                <div className="flex items-center gap-3">
                  <span className="flex-1 truncate text-zinc-300">{j.relativePath ?? j.file.name}</span>
                  <span className="text-zinc-500">{formatBytes(j.sent)} / {formatBytes(j.file.size)}</span>
                  <span className={`w-20 text-right ${j.status === "done" ? "text-teal-400" : j.status === "error" ? "text-red-400" : "text-zinc-400"}`}>
                    {j.status === "uploading" ? `${pct.toFixed(0)}%` : j.status}
                  </span>
                  {j.status === "uploading" && <button onClick={() => cancelJob(j)} className="text-zinc-500 hover:text-red-400">Cancel</button>}
                  {j.status === "error" && <button onClick={() => retryJob(j)} className="text-teal-400 hover:text-teal-300">Retry</button>}
                </div>
                <div className="mt-1 h-1 rounded bg-zinc-800"><div className={`h-1 rounded ${j.status === "error" ? "bg-red-500" : "bg-teal-500"}`} style={{ width: `${pct}%` }} /></div>
                {j.error && <p className="mt-1 text-red-400">{j.error}</p>}
              </div>
            );
          })}
          {data.uploads.filter((u) => !jobs.some((j) => j.uploadId === u.id && (j.status === "uploading" || j.status === "pending"))).map((u) => (
            <div key={u.id} className="flex items-center gap-3 text-xs">
              <span className="flex-1 truncate text-zinc-400">{u.relativePath ?? u.filename}</span>
              <span className="text-zinc-500">unfinished: {formatBytes(u.receivedBytes)} / {formatBytes(u.totalBytes)}</span>
              {!closed && <button onClick={() => pickResume(u)} className="text-teal-400 hover:text-teal-300">Resume…</button>}
              <button onClick={() => discardPending(u)} className="text-zinc-500 hover:text-red-400">Discard</button>
            </div>
          ))}
        </section>
      )}

      {/* Listing */}
      <section className="rounded-xl border border-zinc-800 bg-zinc-900 overflow-hidden">
        <table className="w-full text-sm">
          <thead className="bg-zinc-900/80 text-xs text-zinc-500 border-b border-zinc-800">
            <tr>
              <th className="text-left font-medium px-4 py-2">Name</th>
              <th className="text-left font-medium px-4 py-2 w-36">Type</th>
              <th className="text-right font-medium px-4 py-2 w-28">Size</th>
              <th className="text-left font-medium px-4 py-2 w-56">SHA-256</th>
              <th className="text-left font-medium px-4 py-2 w-44">Added</th>
              <th className="px-4 py-2 w-20" />
            </tr>
          </thead>
          <tbody className="divide-y divide-zinc-800/70">
            {newFolder !== null && (
              <tr>
                <td colSpan={6} className="px-4 py-2">
                  <div className="flex items-center gap-2">
                    <Folder className="h-4 w-4 text-amber-400" />
                    <input autoFocus value={newFolder} onChange={(e) => setNewFolder(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") createFolder(); if (e.key === "Escape") setNewFolder(null); }}
                      placeholder="Folder name" className="rounded border border-zinc-700 bg-zinc-950 px-2 py-1 text-sm text-zinc-200" />
                    <button onClick={createFolder} className="text-xs text-teal-400 hover:text-teal-300">Create</button>
                    <button onClick={() => setNewFolder(null)} className="text-xs text-zinc-500 hover:text-zinc-300">Cancel</button>
                  </div>
                </td>
              </tr>
            )}
            {data.folders.map((f) => (
              <tr key={f.id} className="hover:bg-zinc-800/40 group">
                <td className="px-4 py-2">
                  <button onClick={() => openFolder(f.id)} className="flex items-center gap-2 text-zinc-200 hover:text-white"><Folder className="h-4 w-4 text-amber-400" />{f.name}</button>
                </td>
                <td className="px-4 py-2 text-xs text-zinc-500">Folder</td>
                <td className="px-4 py-2 text-right text-xs text-zinc-500">{f.items + f.folders} item{f.items + f.folders === 1 ? "" : "s"}</td>
                <td />
                <td className="px-4 py-2 text-xs text-zinc-500">{new Date(f.createdAt).toLocaleString()}</td>
                <td className="px-4 py-2 text-right">
                  {!closed && (
                    <span className="opacity-0 group-hover:opacity-100 inline-flex gap-2">
                      <button title="Rename" onClick={() => renameFolder(f)} className="text-zinc-500 hover:text-zinc-200"><Pencil className="h-3.5 w-3.5" /></button>
                      <button title="Delete (empty folders only)" onClick={() => deleteFolder(f)} className="text-zinc-500 hover:text-red-400"><Trash2 className="h-3.5 w-3.5" /></button>
                    </span>
                  )}
                </td>
              </tr>
            ))}
            {data.items.map((it) => {
              const Icon = KIND_ICON[it.kind] ?? FileIcon;
              return (
                <tr key={it.id} onClick={() => setSelected(it.id)} className={`cursor-pointer hover:bg-zinc-800/40 ${selected === it.id ? "bg-zinc-800/60" : ""}`}>
                  <td className="px-4 py-2"><span className="flex items-center gap-2 text-zinc-200"><Icon className="h-4 w-4 text-zinc-500" /><span className="truncate">{it.name}</span>{it.storage === "linked" && <span title={`Linked from ${it.location?.name ?? "a removed location"}: ${it.locationPath}`}><Link2 className="h-3 w-3 text-sky-400" /></span>}<HashBadge status={it.hashStatus} /></span></td>
                  <td className="px-4 py-2 text-xs text-zinc-400">{KIND_LABEL[it.kind] ?? it.kind}</td>
                  <td className="px-4 py-2 text-right text-xs text-zinc-400">{formatBytes(it.sizeBytes)}</td>
                  <td className="px-4 py-2 font-mono text-[11px] text-zinc-500" title={it.sha256 ?? undefined}>{it.sha256 ? `${it.sha256.slice(0, 16)}…` : "—"}</td>
                  <td className="px-4 py-2 text-xs text-zinc-500">{new Date(it.createdAt).toLocaleString()}{it.addedBy ? ` · ${it.addedBy}` : ""}</td>
                  <td className="px-4 py-2 text-right"><a onClick={(e) => e.stopPropagation()} href={`/api/evidence/items/${it.id}/download`} title="Download" className="text-zinc-500 hover:text-zinc-200 inline-block"><Download className="h-3.5 w-3.5" /></a></td>
                </tr>
              );
            })}
            {data.folders.length === 0 && data.items.length === 0 && newFolder === null && (
              <tr><td colSpan={6} className="px-4 py-10 text-center text-sm text-zinc-500">
                {closed ? "No evidence here." : "No evidence here yet. Upload files or a whole folder, or drop files on this page."}
              </td></tr>
            )}
          </tbody>
        </table>
      </section>

      {selected && <ItemPanel itemId={selected} caseId={caseId} onClose={() => setSelected(null)} onChanged={() => { load(); setJobsKey((k) => k + 1); }} />}
    </div>
  );
}

// ── Item details ─────────────────────────────────────────────────────────────

type Custody = { id: string; action: string; actorEmail: string | null; actorIp: string | null; details: Record<string, unknown> | null; at: string };
type ItemDetail = {
  item: ItemRow & { folderId: string | null; expectedHash: string | null; originalPath: string | null; storage: string; derivedFrom: { imageName: string; volume: string; volumeLabel: string; path: string; stream: string | null } | null };
  storage: { kind: "stored"; source: string } | { kind: "linked"; location: string; path: string; locationEnabled: boolean } | null;
  derivedFromItem: { id: string; name: string } | null;
  jobs: { id: string; kind: string; status: string; progressText: string | null; error: string | null }[];
  trail: { id: string; name: string }[];
  custody: Custody[];
  case: { closed: boolean };
};

const ACTION_LABEL: Record<string, string> = {
  added: "Added", hashed: "Hashed", verified: "Hash verified", hash_mismatch: "Hash mismatch", renamed: "Renamed", moved: "Moved",
  notes_changed: "Notes changed", previewed: "Previewed", downloaded: "Downloaded", sent_to_analysis: "Sent to analysis", deleted: "Deleted",
  collected: "Files collected from the image", bitlocker_unlocked: "Encrypted volume unlocked", bitlocker_locked: "Keys forgotten (locked)",
  bitlocker_unlock_failed: "Unlock attempt failed", analysed: "Analysed (artifacts sent to Host Artifacts and Log Analysis)", previewed_in_image: "Previewed a file inside the image",
  image_verified: "Image data verified against its stored hash", image_hash_mismatch: "Image data does NOT match its stored hash", image_hashed: "Image data hashed",
  cited_in_final_report: "Cited in a final report",
};

function ItemPanel({ itemId, caseId, onClose, onChanged }: { itemId: string; caseId: string; onClose: () => void; onChanged: () => void }) {
  const [d, setD] = useState<ItemDetail | null>(null);
  const [notes, setNotes] = useState("");
  const [preview, setPreview] = useState<{ offset: number; size: number; bytes: Uint8Array } | null>(null);
  const [mode, setMode] = useState<"hex" | "text">("hex");
  const [folders, setFolders] = useState<{ id: string; path: string }[] | null>(null);

  const load = useCallback(async () => {
    const res = await fetch(`/api/evidence/items/${itemId}`);
    if (!res.ok) { onClose(); return; }
    const body = await res.json();
    setD(body);
    setNotes(body.item.notes ?? "");
  }, [itemId, onClose]);
  useEffect(() => { setPreview(null); setFolders(null); load(); }, [load]);
  // While a linked item is being hashed, follow it.
  const hashing = d?.item.hashStatus === "pending";
  useEffect(() => {
    if (!hashing) return;
    const t = setInterval(() => { load(); }, 3000);
    return () => { clearInterval(t); };
  }, [hashing, load]);
  useEffect(() => { if (d && !hashing) onChanged(); }, [hashing]); // eslint-disable-line react-hooks/exhaustive-deps

  async function rehash() {
    const res = await fetch(`/api/evidence/items/${itemId}/hash`, { method: "POST" });
    if (!res.ok) { alert((await res.json().catch(() => ({}))).error ?? "Could not start hashing."); return; }
    await load();
    onChanged();
  }

  async function patch(body: Record<string, unknown>) {
    const res = await fetch(`/api/evidence/items/${itemId}`, { method: "PATCH", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    if (!res.ok) { alert((await res.json().catch(() => ({}))).error ?? "Could not save."); return; }
    await load();
    onChanged();
  }

  async function loadPreview(offset: number) {
    const res = await fetch(`/api/evidence/items/${itemId}/preview?offset=${offset}`);
    const body = await res.json().catch(() => ({}));
    if (!res.ok) { alert(body.error ?? "Could not read the file."); return; }
    const bin = atob(body.data);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    setPreview({ offset: body.offset, size: Number(body.size), bytes });
    if (offset === 0) load();
  }

  async function remove() {
    if (!d) return;
    if (!confirm(`Delete "${d.item.name}" from the Evidence Store? Its custody log is kept; the file is removed unless another item holds the same bytes.`)) return;
    const res = await fetch(`/api/evidence/items/${itemId}`, { method: "DELETE" });
    if (!res.ok) { alert((await res.json().catch(() => ({}))).error ?? "Could not delete."); return; }
    onClose();
    onChanged();
  }

  async function openMove() {
    const res = await fetch(`/api/cases/${caseId}/evidence/folders`);
    const body = await res.json().catch(() => ({ folders: [] }));
    setFolders(body.folders ?? []);
  }

  const hexLines = useMemo(() => {
    if (!preview) return [];
    const lines: string[] = [];
    for (let i = 0; i < preview.bytes.length; i += 16) {
      const row = preview.bytes.subarray(i, i + 16);
      const hex = Array.from(row, (b) => b.toString(16).padStart(2, "0")).join(" ").padEnd(47, " ");
      const ascii = Array.from(row, (b) => (b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : ".")).join("");
      lines.push(`${(preview.offset + i).toString(16).padStart(10, "0")}  ${hex}  ${ascii}`);
    }
    return lines;
  }, [preview]);
  const text = useMemo(() => (preview ? new TextDecoder("utf-8", { fatal: false }).decode(preview.bytes) : ""), [preview]);

  if (!d) return null;
  const closed = d.case.closed;
  const it = d.item;

  return (
    <aside className="fixed right-0 top-0 h-full w-[640px] max-w-full overflow-y-auto border-l border-zinc-800 bg-zinc-950 p-5 shadow-2xl z-40 space-y-4">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 className="text-base font-semibold text-zinc-100 break-all">{it.name}</h2>
          <p className="text-xs text-zinc-500">/{d.trail.map((t) => t.name).join("/")} · {KIND_LABEL[it.kind] ?? it.kind} · {formatBytes(it.sizeBytes)} ({Number(it.sizeBytes).toLocaleString()} bytes)</p>
        </div>
        <button onClick={onClose} className="text-zinc-500 hover:text-zinc-200"><X className="h-4 w-4" /></button>
      </div>

      <div className="flex flex-wrap gap-2">
        <a href={`/api/evidence/items/${it.id}/download`} className="flex items-center gap-1.5 rounded-md border border-zinc-800 px-2.5 py-1.5 text-xs text-zinc-300 hover:border-zinc-600"><Download className="h-3.5 w-3.5" /> Download</a>
        <button onClick={() => loadPreview(0)} className="flex items-center gap-1.5 rounded-md border border-zinc-800 px-2.5 py-1.5 text-xs text-zinc-300 hover:border-zinc-600"><Eye className="h-3.5 w-3.5" /> Preview</button>
        {!closed && <>
          <button onClick={() => { const name = prompt("Rename", it.name); if (name && name !== it.name) patch({ name }); }} className="flex items-center gap-1.5 rounded-md border border-zinc-800 px-2.5 py-1.5 text-xs text-zinc-300 hover:border-zinc-600"><Pencil className="h-3.5 w-3.5" /> Rename</button>
          <button onClick={openMove} className="flex items-center gap-1.5 rounded-md border border-zinc-800 px-2.5 py-1.5 text-xs text-zinc-300 hover:border-zinc-600"><FolderInput className="h-3.5 w-3.5" /> Move…</button>
          <button onClick={remove} className="flex items-center gap-1.5 rounded-md border border-zinc-800 px-2.5 py-1.5 text-xs text-red-400 hover:border-red-800"><Trash2 className="h-3.5 w-3.5" /> Delete</button>
        </>}
      </div>

      {!closed && it.sha256 && <SendPanel item={it} />}

      {it.kind === "disk_image" && <ImageSummary itemId={it.id} caseId={caseId} closed={closed} hashed={!!it.sha256} onJobStarted={onChanged} />}

      {folders && (
        <div className="rounded-md border border-zinc-800 p-3 space-y-2">
          <p className="text-xs text-zinc-400">Move to:</p>
          <div className="max-h-48 overflow-auto text-xs">
            {[{ id: "", path: "/ (Evidence root)" }, ...folders].map((f) => (
              <button key={f.id || "root"} onClick={() => { setFolders(null); patch({ folderId: f.id || null }); }} disabled={(f.id || null) === it.folderId}
                className="block w-full text-left px-2 py-1 rounded hover:bg-zinc-800 disabled:text-zinc-600 text-zinc-300">{f.path}</button>
            ))}
          </div>
          <button onClick={() => setFolders(null)} className="text-xs text-zinc-500 hover:text-zinc-300">Cancel</button>
        </div>
      )}

      <dl className="grid grid-cols-[110px_1fr] gap-x-3 gap-y-1.5 text-xs">
        {it.sha256 ? <>
          <dt className="text-zinc-500">SHA-256</dt><dd className="font-mono text-zinc-300 break-all select-all">{it.sha256}</dd>
          <dt className="text-zinc-500">SHA-1</dt><dd className="font-mono text-zinc-300 break-all select-all">{it.sha1}</dd>
          <dt className="text-zinc-500">MD5</dt><dd className="font-mono text-zinc-300 break-all select-all">{it.md5}</dd>
        </> : <>
          <dt className="text-zinc-500">Hashes</dt>
          <dd className="text-zinc-400">
            {it.hashStatus === "failed"
              ? <span className="text-red-400">Hashing failed{d.jobs.find((j) => j.kind === "hash_linked" && j.error)?.error ? `: ${d.jobs.find((j) => j.kind === "hash_linked" && j.error)!.error}` : ""}. {!closed && <button onClick={rehash} className="inline-flex items-center gap-1 text-teal-400 hover:text-teal-300"><RefreshCw className="h-3 w-3" /> Hash again</button>}</span>
              : <span className="inline-flex items-center gap-1.5"><Loader2 className="h-3 w-3 animate-spin" /> Hashing{d.jobs.find((j) => j.kind === "hash_linked" && j.progressText)?.progressText ? ` (${d.jobs.find((j) => j.kind === "hash_linked")!.progressText})` : ""}… It can be previewed and downloaded meanwhile; sending it to an analysis waits for the hash.</span>}
          </dd>
        </>}
        {it.expectedHash && <><dt className="text-zinc-500">Expected</dt><dd className="font-mono break-all"><span className="text-zinc-300">{it.expectedHash}</span> <HashBadge status={it.hashStatus} /></dd></>}
        {it.originalPath && <><dt className="text-zinc-500">Uploaded as</dt><dd className="text-zinc-300 break-all">{it.originalPath}</dd></>}
        {d.storage?.kind === "linked" ? <>
          <dt className="text-zinc-500">Linked from</dt>
          <dd className="text-zinc-300 break-all">{d.storage.location}: {d.storage.path} <span className="text-zinc-500">(read where it is; not copied){!d.storage.locationEnabled ? " — the location is disabled" : ""}</span></dd>
        </> : <><dt className="text-zinc-500">Stored on</dt><dd className="text-zinc-300">{d.storage?.kind === "stored" ? d.storage.source : "—"}</dd></>}
        {it.derivedFrom && <>
          <dt className="text-zinc-500">Collected from</dt>
          <dd className="text-zinc-300 break-all">
            {d.derivedFromItem
              ? <Link href={`/disk-analysis/${d.derivedFromItem.id}/explore?volume=${encodeURIComponent(it.derivedFrom.volume)}&path=${encodeURIComponent(it.derivedFrom.path.replace(/^\/+/, "/").split("/").slice(0, -1).join("/") || "/")}`} className="text-teal-400 hover:text-teal-300">{it.derivedFrom.imageName}</Link>
              : <span>{it.derivedFrom.imageName} <span className="text-zinc-500">(deleted)</span></span>}
            {" "}· {it.derivedFrom.volumeLabel} · {it.derivedFrom.path.replace(/^\/+/, "/")}{it.derivedFrom.stream ? `:${it.derivedFrom.stream}` : ""}
          </dd>
        </>}
        <dt className="text-zinc-500">Added</dt><dd className="text-zinc-300">{new Date(it.createdAt).toLocaleString()}{it.addedBy ? ` by ${it.addedBy}` : ""}</dd>
      </dl>

      <div>
        <p className="text-xs text-zinc-500 mb-1">Notes</p>
        <textarea value={notes} onChange={(e) => setNotes(e.target.value)} disabled={closed} rows={3}
          className="w-full rounded border border-zinc-800 bg-zinc-900 px-2 py-1.5 text-xs text-zinc-200 disabled:opacity-60" placeholder="Acquisition details, seal numbers, who handed it over…" />
        {!closed && notes !== (it.notes ?? "") && <button onClick={() => patch({ notes })} className="mt-1 text-xs text-teal-400 hover:text-teal-300">Save notes</button>}
      </div>

      {preview && (
        <div className="space-y-2">
          <div className="flex items-center justify-between text-xs">
            <span className="text-zinc-500">Bytes {preview.offset.toLocaleString()}–{(preview.offset + preview.bytes.length).toLocaleString()} of {preview.size.toLocaleString()}</span>
            <span className="flex gap-2">
              <button onClick={() => setMode("hex")} className={mode === "hex" ? "text-zinc-100" : "text-zinc-500"}>Hex</button>
              <button onClick={() => setMode("text")} className={mode === "text" ? "text-zinc-100" : "text-zinc-500"}>Text</button>
              <button disabled={preview.offset === 0} onClick={() => loadPreview(Math.max(0, preview.offset - 65536))} className="text-zinc-400 disabled:text-zinc-700">‹ Prev</button>
              <button disabled={preview.offset + preview.bytes.length >= preview.size} onClick={() => loadPreview(preview.offset + preview.bytes.length)} className="text-zinc-400 disabled:text-zinc-700">Next ›</button>
              <button onClick={() => setPreview(null)} className="text-zinc-500"><X className="h-3.5 w-3.5" /></button>
            </span>
          </div>
          <pre className="max-h-96 overflow-auto rounded border border-zinc-800 bg-black/60 p-2 text-[11px] leading-4 text-zinc-300 whitespace-pre">{mode === "hex" ? hexLines.join("\n") : text}</pre>
        </div>
      )}

      <div>
        <h3 className="text-xs font-semibold text-zinc-400 mb-2">Chain of custody</h3>
        <ol className="space-y-1.5 text-xs">
          {d.custody.map((c) => (
            <li key={c.id} className="border-l border-zinc-800 pl-3">
              <span className="text-zinc-200">{ACTION_LABEL[c.action] ?? c.action}</span>
              <span className="text-zinc-500"> · {new Date(c.at).toLocaleString()} · {c.actorEmail ?? "system"}{c.actorIp ? ` (${c.actorIp})` : ""}</span>
              {c.details && Object.keys(c.details).length > 0 && (
                <div className="text-zinc-500 break-all">
                  {Object.entries(c.details).filter(([, v]) => v !== null && v !== undefined && v !== "").map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : String(v)}`).join(" · ")}
                </div>
              )}
            </li>
          ))}
        </ol>
      </div>
    </aside>
  );
}

// ── Send an item to an analysis ──────────────────────────────────────────────

function SendPanel({ item }: { item: ItemRow }) {
  const [target, setTarget] = useState<"log" | "pcap" | "ram" | "investigation" | null>(null);
  const [decoders, setDecoders] = useState<{ name: string; title: string | null; enabled: boolean }[]>([]);
  const [sourceType, setSourceType] = useState("");
  const [osType, setOsType] = useState("windows");
  const [hostname, setHostname] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{ href: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const lower = item.name.toLowerCase();
  const isEvtx = item.kind === "evtx" || lower.endsWith(".evtx");
  const isZip = lower.endsWith(".zip");

  useEffect(() => {
    setTarget(item.kind === "pcap" ? "pcap" : item.kind === "memory_image" ? "ram" : null);
    setResult(null); setError(null);
  }, [item.id, item.kind]);
  useEffect(() => {
    if (target !== "log" || decoders.length) return;
    fetch("/api/log-analysis/decoders").then((r) => r.json()).then((d) => setDecoders((d.decoders ?? []).filter((x: { enabled: boolean }) => x.enabled))).catch(() => {});
  }, [target, decoders.length]);

  async function send() {
    if (!target) return;
    setBusy(true); setError(null); setResult(null);
    try {
      const r = await sendItem(item.id, target === "investigation"
        ? { target }
        : { target, sourceType: sourceType || undefined, osType: target === "ram" ? osType : undefined, hostname: hostname.trim() || undefined });
      setResult({ href: r.href });
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const tab = (t: "log" | "pcap" | "ram" | "investigation", label: string) => (
    <button onClick={() => { setTarget(t); setResult(null); setError(null); }}
      className={`rounded-md border px-2.5 py-1 text-xs ${target === t ? "border-teal-700 bg-teal-900/30 text-teal-300" : "border-zinc-800 text-zinc-400 hover:text-zinc-200"}`}>{label}</button>
  );

  return (
    <div className="rounded-md border border-zinc-800 p-3 space-y-2 text-xs">
      <div className="flex items-center gap-2">
        <span className="text-zinc-400 mr-1">Send to</span>
        {tab("log", "Log Analysis")}{tab("pcap", "PCAP Analysis")}{tab("ram", "RAM Analysis")}{isZip && tab("investigation", "Investigations")}
      </div>
      {target && (
        <div className="space-y-2">
          {target === "log" && !isEvtx && (
            <select value={sourceType} onChange={(e) => setSourceType(e.target.value)} className="w-full rounded border border-zinc-800 bg-zinc-900 px-2 py-1 text-zinc-200">
              <option value="">Choose the log format…</option>
              {decoders.map((d) => <option key={d.name} value={d.name}>{d.title || d.name}</option>)}
            </select>
          )}
          {target === "log" && isEvtx && <p className="text-zinc-500">Windows event log: converted and decoded as Windows events.</p>}
          {target === "ram" && (
            <select value={osType} onChange={(e) => setOsType(e.target.value)} className="w-full rounded border border-zinc-800 bg-zinc-900 px-2 py-1 text-zinc-200">
              {Object.entries(ALLOWED_EXTENSIONS_BY_OS).map(([os, exts]) => <option key={os} value={os}>{os} ({exts.join(", ")})</option>)}
            </select>
          )}
          {target === "investigation"
            ? <p className="text-zinc-500">The collector&apos;s investigation archive: its findings, evidence and timeline become an investigation in this case.</p>
            : <input value={hostname} onChange={(e) => setHostname(e.target.value)} placeholder="Hostname (optional)" className="w-full rounded border border-zinc-800 bg-zinc-900 px-2 py-1 text-zinc-200" />}
          <div className="flex items-center gap-3">
            <button disabled={busy || (target === "log" && !isEvtx && !sourceType)} onClick={send}
              className="flex items-center gap-1.5 rounded-md bg-teal-600 px-3 py-1.5 text-white hover:bg-teal-500 disabled:opacity-50">
              {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <ArrowRight className="h-3.5 w-3.5" />} Send
            </button>
            {result && <Link href={result.href} className="text-teal-300 hover:text-teal-200">Sent — open the analysis ↗</Link>}
            {error && <span className="text-red-400">{error}</span>}
          </div>
          <p className="text-zinc-600">The analysis gets its own copy (a link when possible, so no extra space); deleting it never touches the evidence.</p>
        </div>
      )}
    </div>
  );
}
