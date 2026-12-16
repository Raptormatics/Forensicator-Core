"use client";
/**
 * Disk explorer: browse the partitions and file systems inside a disk image in a case's
 * Evidence Store, see each file's full metadata, preview it as hex or text, and collect
 * files or folders into the store (hashed, with where they came from). Read-only: nothing
 * in the image is ever changed or executed. Closed cases: browse and preview only.
 * The volume and folder are in the URL (?volume=p2&path=/Users), so back/forward work.
 * Lives under Disk Analysis like the image page; the old case-scoped address redirects here.
 */
import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useParams, useRouter, useSearchParams } from "next/navigation";
import {
  ArrowLeft, ArrowUp, ChevronRight, Download, Eye, File as FileIcon, Folder, HardDrive, Link2, Loader2, Search, ShieldAlert, ShieldCheck,
} from "lucide-react";
import { formatBytes } from "@/lib/evidence/client-upload";
import { EvidenceJobs } from "@/components/evidence/evidence-jobs";
import { BytePreview, decodeBase64, type PreviewChunk } from "@/components/evidence/byte-preview";
import { FORMAT_LABEL, FS_LABEL, OS_LABEL, volumeName, type ImageInfo, type ImageVerify, type ImageVolume } from "@/components/evidence/image-summary";

type Entry = {
  name: string; type: "dir" | "file" | "link"; size: number; modified: string | null; created: string | null; accessed: string | null;
  changed?: string | null; ads?: number; localTime?: boolean;
};
type Detail = Entry & {
  ntfs?: { mftEntry: number; sequence: number; allocated: boolean; attributeFlags: number; streams: { name: string; size: number }[];
    fileNameTimes: { name: string; namespace: number; created: string | null; modified: string | null; accessed: string | null; changed: string | null }[] };
  ext?: Record<string, unknown>; hfs?: Record<string, unknown>; apfs?: Record<string, unknown>; fat?: { attributeFlags: number };
};

const PAGE = 500;

function when(t: string | null | undefined, local?: boolean): string {
  if (!t) return "";
  // FAT times are the writing machine's local time with no zone: show them as written.
  if (local || !t.endsWith("Z")) return t.replace("T", " ").replace(/\.\d+$/, "") + " (local)";
  return new Date(t).toLocaleString();
}

const NTFS_FLAGS: [number, string][] = [[0x1, "read-only"], [0x2, "hidden"], [0x4, "system"], [0x20, "archive"], [0x100, "temporary"], [0x200, "sparse"], [0x400, "reparse point"], [0x800, "compressed"], [0x1000, "offline"], [0x2000, "not indexed"], [0x4000, "encrypted"]];
const flagText = (f: number) => NTFS_FLAGS.filter(([b]) => f & b).map(([, n]) => n).join(", ") || "none";

export default function DiskExplorerPage() {
  const { itemId } = useParams<{ itemId: string }>();
  const search = useSearchParams();
  const router = useRouter();

  const [image, setImage] = useState<{ item: { name: string; caseId: string; sizeBytes: string; storage: string }; info: ImageInfo; verify: ImageVerify | null; closed: boolean } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const volumes = image?.info.volumes ?? [];
  // The first volume holding a file system: a partition, else an LVM logical volume or APFS volume.
  const firstReadable = volumes.find((v) => v.readable && !v.apfsVolumes && v.fs !== "lvm")?.id
    ?? volumes.flatMap((v) => v.logicalVolumes ?? []).find((l) => l.readable)?.id
    ?? volumes.find((v) => v.apfsVolumes?.length)?.apfsVolumes?.find((a) => !a.locked)?.id ?? null;
  const volume = search.get("volume") ?? firstReadable;
  const path = search.get("path") ?? "/";
  const deletedView = search.get("deleted") === "1";

  const [listing, setListing] = useState<{ total: number; entries: Entry[]; sorted: boolean } | null>(null);
  const [listError, setListError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [offset, setOffset] = useState(0);
  const [filter, setFilter] = useState("");
  const [appliedFilter, setAppliedFilter] = useState("");
  const [goto, setGoto] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const [detail, setDetail] = useState<Detail | null>(null);
  const [preview, setPreview] = useState<{ chunk: PreviewChunk; stream: string | null } | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [jobsKey, setJobsKey] = useState(0);

  useEffect(() => {
    fetch(`/api/evidence/items/${itemId}/image`).then(async (r) => {
      const b = await r.json().catch(() => ({}));
      if (!r.ok) setError(b.error ?? "Could not open the image."); else setImage(b);
    });
  }, [itemId]);

  const navigate = useCallback((v: string, p: string, deleted = false) => {
    router.push(`/disk-analysis/${itemId}/explore?volume=${encodeURIComponent(v)}&path=${encodeURIComponent(p)}${deleted ? "&deleted=1" : ""}`);
  }, [router, itemId]);

  const list = useCallback(async (off: number, flt: string) => {
    if (!volume || deletedView) return;
    setLoading(true); setListError(null);
    const q = new URLSearchParams({ volume, path, offset: String(off), limit: String(PAGE), filter: flt });
    const res = await fetch(`/api/evidence/items/${itemId}/image/list?${q}`);
    const body = await res.json().catch(() => ({}));
    setLoading(false);
    if (!res.ok) { setListError(body.error ?? "Could not read this folder."); setListing(null); return; }
    setListing(body); setOffset(off);
  }, [itemId, volume, path, deletedView]);

  useEffect(() => { setSelected(null); setDetail(null); setPreview(null); setFilter(""); setAppliedFilter(""); setGoto(path); list(0, ""); }, [list, path]);

  const childPath = (name: string) => (path === "/" ? `/${name}` : `${path}/${name}`);

  async function select(e: Entry) {
    const p = childPath(e.name);
    setSelected(p); setDetail(null); setPreview(null);
    const res = await fetch(`/api/evidence/items/${itemId}/image/entry?volume=${encodeURIComponent(volume!)}&path=${encodeURIComponent(p)}`);
    const body = await res.json().catch(() => ({}));
    if (res.ok) setDetail(body.entry); else setNotice(body.error ?? "Could not read the entry.");
  }

  async function loadPreview(off: number, stream: string | null) {
    if (!selected) return;
    const q = new URLSearchParams({ volume: volume!, path: selected, offset: String(off) });
    if (stream) q.set("stream", stream);
    const res = await fetch(`/api/evidence/items/${itemId}/image/preview?${q}`);
    const body = await res.json().catch(() => ({}));
    if (!res.ok) { setNotice(body.error ?? "Could not read the file."); return; }
    setPreview({ chunk: { offset: body.offset, size: body.size, bytes: decodeBase64(body.data) }, stream });
  }

  async function collect(p: string, stream: string | null) {
    const res = await fetch(`/api/evidence/items/${itemId}/image/collect`, {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ volume, path: p, stream }),
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) { setNotice(body.error ?? "Could not start collecting."); return; }
    setNotice(`Collecting ${p}${stream ? `:${stream}` : ""} into the Evidence Store, under "Collected from ${image?.item.name}".`);
    setJobsKey((k) => k + 1);
  }

  if (error) return <div className="p-6 space-y-3"><BackLink itemId={itemId} /><p className="text-sm text-red-400">{error}</p></div>;
  if (!image) return <div className="p-6 text-sm text-zinc-500 flex items-center gap-2"><Loader2 className="h-4 w-4 animate-spin" /> Opening the image…</div>;

  const closed = image.closed;
  const caseId = image.item.caseId;
  const crumbs = path.split("/").filter(Boolean);
  const vol: ImageVolume | undefined = volumes.find((v) => v.id === volume?.split(".")[0]);
  const shadow = vol?.shadowCopies?.find((s) => s.id === volume);
  const lv = vol?.logicalVolumes?.find((l) => l.id === volume);
  const fsOf = lv ?? vol;
  const fsName = fsOf ? (fsOf.fsDetail ?? FS_LABEL[fsOf.fs ?? ""] ?? fsOf.fs ?? "") : "";
  const canDeleted = (lv ?? vol)?.fs === "ntfs" && !volume?.includes(".v");

  return (
    <div className="p-6 space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <BackLink itemId={itemId} name={image.item.name} caseId={caseId} />
          <h1 className="text-lg font-semibold text-zinc-100 mt-1 flex items-center gap-2"><HardDrive className="h-5 w-5 text-zinc-500" /> {image.item.name}</h1>
          <p className="text-xs text-zinc-500 mt-0.5">
            {FORMAT_LABEL[image.info.format] ?? image.info.format} · {formatBytes(image.info.mediaSize)} disk
            {image.item.storage === "linked" && <span className="inline-flex items-center gap-1 ml-1"> · <Link2 className="h-3 w-3 text-sky-400" /> read from its evidence location</span>}
            {" "}· read-only: nothing in the image is changed
          </p>
        </div>
        {image.verify?.status === "verified" && <span className="flex items-center gap-1.5 text-xs text-teal-400"><ShieldCheck className="h-4 w-4" /> Image verified against its stored hash</span>}
        {image.verify?.status === "mismatch" && <span className="flex items-center gap-1.5 text-xs text-red-400"><ShieldAlert className="h-4 w-4" /> Image data does not match its stored hash</span>}
      </div>

      {notice && <div className="rounded-md border border-teal-800 bg-teal-950/30 px-3 py-2 text-xs text-teal-200 flex justify-between"><span>{notice}</span><button onClick={() => setNotice(null)} className="text-teal-500">×</button></div>}
      <EvidenceJobs caseId={caseId} refreshKey={jobsKey} />

      <div className="grid grid-cols-[230px_1fr] gap-4">
        {/* Volumes */}
        <nav className="space-y-1">
          <p className="text-[11px] uppercase tracking-wide text-zinc-500 mb-1">{image.info.partitionScheme === "none" ? "Volume" : `Partitions (${image.info.partitionScheme.toUpperCase()})`}</p>
          {volumes.map((v) => (
            <div key={v.id}>
              <button disabled={!v.readable || !!v.apfsVolumes || v.fs === "lvm"} onClick={() => navigate(v.id, "/")} title={v.error ?? v.type ?? undefined}
                className={`w-full text-left rounded px-2 py-1.5 text-xs ${volume === v.id && !deletedView ? "bg-zinc-800 text-zinc-100" : v.readable && v.fs !== "lvm" ? "text-zinc-300 hover:bg-zinc-900" : "text-zinc-500 cursor-default"}`}>
                <div>{volumeName(v)}{v.os ? <span className="text-sky-400"> · {OS_LABEL[v.os]}</span> : null}</div>
                <div className="text-[11px] text-zinc-500">{v.bitlocker ? `BitLocker (${v.bitlocker.locked ? "locked" : "unlocked"}) · ` : ""}{v.luks ? `LUKS${v.luks.version ?? ""} (${v.luks.locked ? "locked" : "unlocked"}) · ` : ""}{v.fs === "lvm" ? `LVM volume group${v.label ? ` ${v.label}` : ""}` : v.fs ? (v.fsDetail ?? FS_LABEL[v.fs] ?? v.fs) : "unknown"} · {formatBytes(v.size)}</div>
                {v.error && <div className="text-[11px] text-amber-500">{v.error}</div>}
              </button>
              {(v.bitlocker?.locked || v.luks?.locked) && <Link href={`/disk-analysis/${itemId}`} className="ml-3 block px-2 text-[11px] text-teal-400 hover:text-teal-300">Unlock on the image page →</Link>}
              {v.logicalVolumes?.map((l) => (
                <button key={l.id} disabled={!l.readable} onClick={() => navigate(l.id, "/")} title={l.error ?? undefined}
                  className={`ml-3 w-[calc(100%-0.75rem)] text-left rounded px-2 py-1 text-xs ${volume === l.id && !deletedView ? "bg-zinc-800 text-zinc-100" : l.readable ? "text-zinc-300 hover:bg-zinc-900" : "text-zinc-600"}`}>
                  {l.name}{l.os ? <span className="text-sky-400"> · {OS_LABEL[l.os]}</span> : null}
                  <span className="block text-[11px] text-zinc-500">{l.fs ? (FS_LABEL[l.fs] ?? l.fs) : "unknown"}{l.label ? ` “${l.label}”` : ""} · {formatBytes(l.size)}</span>
                </button>
              ))}
              {v.fs === "ntfs" && v.readable && (
                <button onClick={() => navigate(v.id, "/", true)} title="Unused MFT records that still have a name: files and folders deleted from this volume"
                  className={`ml-3 w-[calc(100%-0.75rem)] text-left rounded px-2 py-1 text-xs ${volume === v.id && deletedView ? "bg-zinc-800 text-zinc-100" : "text-zinc-400 hover:bg-zinc-900"}`}>
                  Deleted files
                </button>
              )}
              {v.shadowCopies?.map((sc) => (
                <button key={sc.id} onClick={() => navigate(sc.id, "/")} title="Volume shadow copy: the volume as it was when the snapshot was taken"
                  className={`ml-3 w-[calc(100%-0.75rem)] text-left rounded px-2 py-1 text-xs ${volume === sc.id ? "bg-zinc-800 text-zinc-100" : "text-zinc-400 hover:bg-zinc-900"}`}>
                  Shadow copy {sc.index}{sc.created ? <span className="block text-[11px] text-zinc-500">{new Date(sc.created).toLocaleString()}</span> : null}
                </button>
              ))}
              {v.apfsVolumes?.map((a) => (
                <button key={a.id} disabled={a.locked} onClick={() => navigate(a.id, "/")}
                  className={`ml-3 w-[calc(100%-0.75rem)] text-left rounded px-2 py-1 text-xs ${volume === a.id ? "bg-zinc-800 text-zinc-100" : a.locked ? "text-zinc-600" : "text-zinc-300 hover:bg-zinc-900"}`}>
                  {a.name}{a.locked ? " (encrypted)" : ""}{a.os ? <span className="text-sky-400"> · {OS_LABEL[a.os]}</span> : null}
                </button>
              ))}
            </div>
          ))}
          {!firstReadable && <p className="text-xs text-zinc-500 px-2">No file system in this image can be read.</p>}
        </nav>

        {/* Folder, or the volume's deleted files */}
        {deletedView && volume ? <DeletedFiles itemId={itemId} volume={volume} closed={closed} canScan={canDeleted} onCollected={(msg) => { setNotice(msg); setJobsKey((k) => k + 1); }} /> :
        <section className="min-w-0 space-y-3">
          <div className="flex flex-wrap items-center gap-2 text-sm">
            <button disabled={path === "/"} onClick={() => navigate(volume!, "/" + crumbs.slice(0, -1).join("/"))} className="text-zinc-400 hover:text-zinc-100 disabled:text-zinc-700" title="Up"><ArrowUp className="h-4 w-4" /></button>
            <button onClick={() => navigate(volume!, "/")} className="text-zinc-400 hover:text-zinc-100">{shadow ? `Shadow copy ${shadow.index}` : fsName || "root"}</button>
            {crumbs.map((c, i) => (
              <span key={i} className="flex items-center gap-1">
                <ChevronRight className="h-3.5 w-3.5 text-zinc-600" />
                <button onClick={() => navigate(volume!, "/" + crumbs.slice(0, i + 1).join("/"))} className={i === crumbs.length - 1 ? "text-zinc-100 font-medium" : "text-zinc-400 hover:text-zinc-100"}>{c}</button>
              </span>
            ))}
            <div className="ml-auto flex items-center gap-2">
              <form onSubmit={(e) => { e.preventDefault(); const p = "/" + goto.replace(/\\/g, "/").split("/").filter(Boolean).join("/"); navigate(volume!, p); }}>
                <input value={goto} onChange={(e) => setGoto(e.target.value)} placeholder="Go to path" className="w-56 rounded border border-zinc-800 bg-zinc-900 px-2 py-1 text-xs text-zinc-200" />
              </form>
              <form onSubmit={(e) => { e.preventDefault(); setAppliedFilter(filter); list(0, filter); }} className="flex items-center gap-1">
                <Search className="h-3.5 w-3.5 text-zinc-500" />
                <input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter by name" className="w-40 rounded border border-zinc-800 bg-zinc-900 px-2 py-1 text-xs text-zinc-200" />
              </form>
              {!closed && path !== "/" && <button onClick={() => collect(path, null)} className="rounded-md border border-zinc-800 px-2.5 py-1 text-xs text-zinc-300 hover:border-zinc-600" title="Copy this folder and everything under it into the Evidence Store">Collect this folder</button>}
            </div>
          </div>

          {listError && <p className="text-xs text-red-400">{listError}</p>}
          <div className="rounded-lg border border-zinc-800 overflow-hidden">
            <table className="w-full text-xs">
              <thead className="bg-zinc-900/60 text-zinc-500">
                <tr><th className="px-3 py-2 text-left font-normal">Name</th><th className="px-3 py-2 text-right font-normal">Size</th><th className="px-3 py-2 text-left font-normal">Modified</th><th className="px-3 py-2 text-left font-normal">Created</th><th className="px-3 py-2 text-left font-normal">Accessed</th><th className="px-3 py-2 text-left font-normal">Changed</th></tr>
              </thead>
              <tbody className="divide-y divide-zinc-900">
                {loading && !listing && <tr><td colSpan={6} className="px-3 py-6 text-center text-zinc-500"><Loader2 className="inline h-4 w-4 animate-spin" /></td></tr>}
                {listing?.entries.map((e) => {
                  const p = childPath(e.name);
                  return (
                    <tr key={e.name} onClick={() => select(e)} onDoubleClick={() => e.type === "dir" && navigate(volume!, p)}
                      className={`cursor-pointer ${selected === p ? "bg-zinc-800/70" : "hover:bg-zinc-900"}`}>
                      <td className="px-3 py-1.5">
                        {e.type === "dir"
                          ? <button onClick={(ev) => { ev.stopPropagation(); navigate(volume!, p); }} className="flex items-center gap-2 text-zinc-200 hover:text-white"><Folder className="h-3.5 w-3.5 text-amber-400" />{e.name}</button>
                          : <span className="flex items-center gap-2 text-zinc-300">{e.type === "link" ? <Link2 className="h-3.5 w-3.5 text-sky-400" /> : <FileIcon className="h-3.5 w-3.5 text-zinc-500" />}{e.name}{e.ads ? <span className="text-[10px] text-amber-400" title="Alternate data streams">+{e.ads} ADS</span> : null}</span>}
                      </td>
                      <td className="px-3 py-1.5 text-right text-zinc-400">{e.type === "dir" ? "" : formatBytes(e.size)}</td>
                      <td className="px-3 py-1.5 text-zinc-400 whitespace-nowrap">{when(e.modified, e.localTime)}</td>
                      <td className="px-3 py-1.5 text-zinc-500 whitespace-nowrap">{when(e.created, e.localTime)}</td>
                      <td className="px-3 py-1.5 text-zinc-500 whitespace-nowrap">{when(e.accessed, e.localTime)}</td>
                      <td className="px-3 py-1.5 text-zinc-500 whitespace-nowrap">{when(e.changed)}</td>
                    </tr>
                  );
                })}
                {listing && listing.entries.length === 0 && <tr><td colSpan={6} className="px-3 py-6 text-center text-zinc-500">{appliedFilter ? "Nothing matches the filter." : "This folder is empty."}</td></tr>}
              </tbody>
            </table>
            {listing && listing.total > PAGE && (
              <div className="flex items-center justify-between px-3 py-2 text-xs text-zinc-500 border-t border-zinc-800">
                <button disabled={offset === 0} onClick={() => list(Math.max(0, offset - PAGE), appliedFilter)} className="disabled:text-zinc-700">‹ Prev</button>
                <span>{offset + 1}–{offset + listing.entries.length} of {listing.total.toLocaleString()}{listing.sorted ? "" : " (in the file system's order)"}</span>
                <button disabled={offset + listing.entries.length >= listing.total} onClick={() => list(offset + PAGE, appliedFilter)} className="disabled:text-zinc-700">Next ›</button>
              </div>
            )}
          </div>

          {/* Details */}
          {selected && (
            <div className="rounded-lg border border-zinc-800 p-4 space-y-3">
              <div className="flex items-start justify-between gap-3">
                <p className="text-sm text-zinc-100 break-all">{selected}</p>
                {detail && detail.type !== "link" && (
                  <div className="flex gap-2 shrink-0">
                    {detail.type === "file" && <button onClick={() => loadPreview(0, null)} className="flex items-center gap-1.5 rounded-md border border-zinc-800 px-2.5 py-1 text-xs text-zinc-300 hover:border-zinc-600"><Eye className="h-3.5 w-3.5" /> Preview</button>}
                    {!closed && <button onClick={() => collect(selected, null)} className="flex items-center gap-1.5 rounded-md bg-teal-600 px-2.5 py-1 text-xs text-white hover:bg-teal-500"><Download className="h-3.5 w-3.5" /> Collect{detail.type === "dir" ? " folder" : ""}</button>}
                  </div>
                )}
              </div>
              {!detail ? <p className="text-xs text-zinc-500"><Loader2 className="inline h-3.5 w-3.5 animate-spin" /></p> : <DetailView d={detail} closed={closed} onPreviewStream={(s) => loadPreview(0, s)} onCollectStream={(s) => collect(selected, s)} />}
              {preview && <BytePreview chunk={preview.chunk} onPage={(o) => loadPreview(o, preview.stream)} onClose={() => setPreview(null)} />}
              {!closed && <p className="text-[11px] text-zinc-500">Collect copies the file into the Evidence Store, hashes it, and records the image, partition and path it came from. To download a file from the image, collect it first, then download it from the store.</p>}
            </div>
          )}
        </section>}
      </div>
    </div>
  );
}

/** Disk Analysis › the image's page, plus the image's place in its case's Evidence Store. */
function BackLink({ itemId, name, caseId }: { itemId: string; name?: string; caseId?: string }) {
  const cls = "text-xs text-zinc-500 hover:text-zinc-300";
  return (
    <p className="flex flex-wrap items-center gap-x-1.5 text-xs text-zinc-600">
      <Link href="/disk-analysis" className={`${cls} inline-flex items-center gap-1`}><ArrowLeft className="h-3 w-3" /> Disk Analysis</Link>
      {name && <><ChevronRight className="h-3 w-3" /><Link href={`/disk-analysis/${itemId}`} className={`${cls} break-all`}>{name}</Link></>}
      {caseId && <><span className="mx-1">·</span><Link href={`/cases/${caseId}/evidence`} className={cls}>Case Evidence Store</Link></>}
    </p>
  );
}

function Row({ label, value, mono }: { label: string; value: React.ReactNode; mono?: boolean }) {
  if (value === null || value === undefined || value === "") return null;
  return <><dt className="text-zinc-500">{label}</dt><dd className={`text-zinc-300 break-all ${mono ? "font-mono" : ""}`}>{value}</dd></>;
}

function DetailView({ d, closed, onPreviewStream, onCollectStream }: { d: Detail; closed: boolean; onPreviewStream: (s: string) => void; onCollectStream: (s: string) => void }) {
  const unix = d.ext ?? d.hfs ?? d.apfs;
  return (
    <div className="space-y-3">
      <dl className="grid grid-cols-[150px_1fr] gap-x-3 gap-y-1 text-xs">
        <Row label="Type" value={d.type === "dir" ? "Folder" : d.type === "link" ? "Symbolic link" : "File"} />
        {d.type !== "dir" && <Row label="Size" value={`${formatBytes(d.size)} (${d.size.toLocaleString()} bytes)`} />}
        <Row label="Modified" value={when(d.modified, d.localTime)} />
        <Row label="Created" value={when(d.created, d.localTime)} />
        <Row label="Accessed" value={when(d.accessed, d.localTime)} />
        <Row label="Changed (metadata)" value={when(d.changed)} />
        {d.ntfs && <>
          <Row label="MFT record" value={`${d.ntfs.mftEntry} (sequence ${d.ntfs.sequence})`} mono />
          <Row label="Allocated" value={d.ntfs.allocated ? "yes" : "no (deleted)"} />
          <Row label="Attributes" value={flagText(d.ntfs.attributeFlags)} />
        </>}
        {d.fat && <Row label="Attributes" value={`0x${d.fat.attributeFlags.toString(16)}`} mono />}
        {unix && <>
          <Row label="Mode" value={unix.modeText as string} mono />
          <Row label="Owner / group" value={unix.uid !== undefined ? `${unix.uid} / ${unix.gid}` : null} mono />
          <Row label="Inode / ID" value={(unix.inode ?? unix.id) as number} mono />
          <Row label="Links" value={unix.links as number} />
          <Row label="Link target" value={unix.linkTarget as string} mono />
          <Row label="Added (HFS+)" value={when(unix.added as string | null)} />
          <Row label="Deleted (ext)" value={when(unix.deleted as string | null)} />
        </>}
      </dl>
      {d.localTime && <p className="text-[11px] text-zinc-500">FAT stores local time with no time zone: times are shown as written, in the clock of the machine that wrote them.</p>}
      {d.ntfs && d.ntfs.fileNameTimes.length > 0 && (
        <div>
          <p className="text-xs text-zinc-400 mb-1">$FILE_NAME times <span className="text-zinc-500">(set by Windows when the name is created or moved; compare with the times above to spot timestomping)</span></p>
          <table className="w-full text-[11px]">
            <thead className="text-zinc-500"><tr><th className="text-left font-normal">Name</th><th className="text-left font-normal">Created</th><th className="text-left font-normal">Modified</th><th className="text-left font-normal">Accessed</th><th className="text-left font-normal">Changed</th></tr></thead>
            <tbody>{d.ntfs.fileNameTimes.map((f, i) => (
              <tr key={i} className="text-zinc-300"><td>{f.name}{f.namespace === 2 ? " (8.3)" : ""}</td><td>{when(f.created)}</td><td>{when(f.modified)}</td><td>{when(f.accessed)}</td><td>{when(f.changed)}</td></tr>
            ))}</tbody>
          </table>
        </div>
      )}
      {d.ntfs && d.ntfs.streams.length > 0 && (
        <div>
          <p className="text-xs text-zinc-400 mb-1">Alternate data streams</p>
          <ul className="text-xs space-y-1">{d.ntfs.streams.map((s) => (
            <li key={s.name} className="flex items-center gap-3 text-zinc-300">
              <span className="font-mono">{s.name}</span><span className="text-zinc-500">{formatBytes(s.size)}</span>
              <button onClick={() => onPreviewStream(s.name)} className="text-teal-400 hover:text-teal-300">Preview</button>
              {!closed && <button onClick={() => onCollectStream(s.name)} className="text-teal-400 hover:text-teal-300">Collect</button>}
            </li>
          ))}</ul>
        </div>
      )}
    </div>
  );
}

type DeletedEntry = Entry & { mft: number; folder: string; parentAllocated: boolean };

/** Deleted files on an NTFS volume: unused MFT records that still have a name, scanned in
 *  batches of 20,000 records. Their data may since have been overwritten. */
function DeletedFiles({ itemId, volume, closed, canScan, onCollected }: { itemId: string; volume: string; closed: boolean; canScan: boolean; onCollected: (msg: string) => void }) {
  const [rows, setRows] = useState<DeletedEntry[]>([]);
  const [next, setNext] = useState(0);
  const [total, setTotal] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  const [sel, setSel] = useState<DeletedEntry | null>(null);
  const [detail, setDetail] = useState<Detail | null>(null);
  const [preview, setPreview] = useState<PreviewChunk | null>(null);

  const scan = useCallback(async (from: number) => {
    setBusy(true); setError(null);
    const res = await fetch(`/api/evidence/items/${itemId}/image/deleted?volume=${encodeURIComponent(volume)}&offset=${from}&scan=20000`);
    const body = await res.json().catch(() => ({}));
    setBusy(false);
    if (!res.ok) { setError(body.error ?? "Could not scan the MFT."); return; }
    setRows((r) => (from === 0 ? body.entries : [...r, ...body.entries]));
    setNext(body.next); setTotal(body.total);
  }, [itemId, volume]);
  useEffect(() => { setRows([]); setSel(null); if (canScan) scan(0); }, [scan, canScan]);

  async function pick(e: DeletedEntry) {
    setSel(e); setDetail(null); setPreview(null);
    const res = await fetch(`/api/evidence/items/${itemId}/image/entry?volume=${encodeURIComponent(volume)}&path=/&mft=${e.mft}`);
    const body = await res.json().catch(() => ({}));
    if (res.ok) setDetail(body.entry); else setError(body.error ?? "Could not read the record.");
  }
  async function loadPreview(off: number) {
    if (!sel) return;
    const res = await fetch(`/api/evidence/items/${itemId}/image/preview?volume=${encodeURIComponent(volume)}&path=/&mft=${sel.mft}&offset=${off}`);
    const body = await res.json().catch(() => ({}));
    if (!res.ok) { setError(body.error ?? "Could not read the file."); return; }
    setPreview({ offset: body.offset, size: body.size, bytes: decodeBase64(body.data) });
  }
  async function collect() {
    if (!sel) return;
    const res = await fetch(`/api/evidence/items/${itemId}/image/collect`, {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ volume, path: "/", mft: sel.mft, folder: sel.folder }),
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) { setError(body.error ?? "Could not start collecting."); return; }
    onCollected(`Recovering ${sel.folder === "/" ? "" : sel.folder}/${sel.name} into the Evidence Store, under "Collected from …/Deleted files".`);
  }

  if (!canScan) return <section className="text-xs text-zinc-500">Deleted files can be listed on NTFS volumes.</section>;
  const shown = rows.filter((r) => !filter.trim() || `${r.folder}/${r.name}`.toLowerCase().includes(filter.toLowerCase()));
  return (
    <section className="min-w-0 space-y-3">
      <div className="flex flex-wrap items-center gap-3 text-xs">
        <p className="text-sm text-zinc-200">Deleted files</p>
        <p className="text-zinc-500">{total !== null ? `MFT records 0–${next.toLocaleString()} of ${total.toLocaleString()} scanned · ${rows.length} found` : "Scanning…"}</p>
        {total !== null && next < total && <button disabled={busy} onClick={() => scan(next)} className="rounded-md border border-zinc-800 px-2.5 py-1 text-zinc-300 hover:border-zinc-600 disabled:opacity-50">{busy ? "Scanning…" : "Scan the next 20,000 records"}</button>}
        <input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter by name or folder" className="ml-auto w-56 rounded border border-zinc-800 bg-zinc-900 px-2 py-1 text-zinc-200" />
      </div>
      <p className="text-[11px] text-zinc-500">Records NTFS has marked unused. A deleted file&apos;s data stays readable only until its clusters are reused; what is shown may belong to a newer file.</p>
      {error && <p className="text-xs text-red-400">{error}</p>}
      <div className="rounded-lg border border-zinc-800 overflow-hidden">
        <table className="w-full text-xs">
          <thead className="bg-zinc-900/60 text-zinc-500"><tr><th className="px-3 py-2 text-left font-normal">Name</th><th className="px-3 py-2 text-left font-normal">Was in</th><th className="px-3 py-2 text-right font-normal">Size</th><th className="px-3 py-2 text-left font-normal">Modified</th><th className="px-3 py-2 text-right font-normal">MFT record</th></tr></thead>
          <tbody className="divide-y divide-zinc-900">
            {busy && rows.length === 0 && <tr><td colSpan={5} className="px-3 py-6 text-center text-zinc-500"><Loader2 className="inline h-4 w-4 animate-spin" /></td></tr>}
            {!busy && shown.length === 0 && <tr><td colSpan={5} className="px-3 py-6 text-center text-zinc-500">{rows.length ? "Nothing matches the filter." : "No deleted files in the records scanned so far."}</td></tr>}
            {shown.map((r) => (
              <tr key={r.mft} onClick={() => pick(r)} className={`cursor-pointer ${sel?.mft === r.mft ? "bg-zinc-800/70" : "hover:bg-zinc-900"}`}>
                <td className="px-3 py-1.5 text-zinc-300"><span className="flex items-center gap-2">{r.type === "dir" ? <Folder className="h-3.5 w-3.5 text-amber-400/60" /> : <FileIcon className="h-3.5 w-3.5 text-zinc-500" />}{r.name}</span></td>
                <td className="px-3 py-1.5 text-zinc-500 break-all">{r.folder}{!r.parentAllocated && <span className="text-amber-500/80"> (folder deleted too)</span>}</td>
                <td className="px-3 py-1.5 text-right text-zinc-400">{r.type === "dir" ? "" : formatBytes(r.size)}</td>
                <td className="px-3 py-1.5 text-zinc-500 whitespace-nowrap">{when(r.modified)}</td>
                <td className="px-3 py-1.5 text-right font-mono text-zinc-500">{r.mft}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {sel && (
        <div className="rounded-lg border border-zinc-800 p-4 space-y-3">
          <div className="flex items-start justify-between gap-3">
            <p className="text-sm text-zinc-100 break-all">{sel.folder === "/" ? "" : sel.folder}/{sel.name} <span className="text-xs text-red-400">deleted</span></p>
            {detail && detail.type === "file" && (
              <div className="flex gap-2 shrink-0">
                <button onClick={() => loadPreview(0)} className="flex items-center gap-1.5 rounded-md border border-zinc-800 px-2.5 py-1 text-xs text-zinc-300 hover:border-zinc-600"><Eye className="h-3.5 w-3.5" /> Preview</button>
                {!closed && <button onClick={collect} className="flex items-center gap-1.5 rounded-md bg-teal-600 px-2.5 py-1 text-xs text-white hover:bg-teal-500"><Download className="h-3.5 w-3.5" /> Recover</button>}
              </div>
            )}
          </div>
          {!detail ? <Loader2 className="h-3.5 w-3.5 animate-spin text-zinc-500" /> : <DetailView d={detail} closed={true} onPreviewStream={() => {}} onCollectStream={() => {}} />}
          {preview && <BytePreview chunk={preview} onPage={loadPreview} onClose={() => setPreview(null)} />}
        </div>
      )}
    </section>
  );
}
