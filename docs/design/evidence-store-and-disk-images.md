# Evidence Store and disk images

Status: decisions taken 2026-12-15 (see §11); phases 1a and 1b built (§12). Core feature, in
every edition (not Enterprise).

Inspired by Kogarasu's disk explorer (github.com/23r0534zxt/kogarasu, MIT). Kogarasu is a
single-analyst local tool; Core is a multi-user, multi-organization server, so the design
below keeps its ideas (read images in place, page through folders, collect single files
with provenance, run the artifact parsers over an image) and replaces the parts that only
work for one trusted user on their own machine.

## 1. Goals

1. **One place for a case's evidence.** Every case gets an Evidence Store: a folder tree
   holding disk images, memory images, PCAPs, collector output, log exports and any other
   file. Analysts push files once and send them to any analysis from there, instead of
   uploading the same file again on each analysis page.
2. **Disk images without copying them through the browser.** Images can be uploaded
   (resumable, any size the disk holds) or, more usefully, read in place from storage the
   Core server mounts (NAS, SAN, USB): nothing is copied until the analyst asks for it.
3. **A disk explorer.** Browse partitions and folders of an image, preview files, collect
   single files into the case with their hash and origin.
4. **Analyse image.** Extract the same files the collector gathers and run them through the
   existing Host Artifacts pipeline, so every parser and rule works on disk images too.
5. **Chain of custody.** Every item is hashed on arrival and every action on it (added,
   linked, collected, previewed, downloaded, sent to analysis, deleted) is logged with who
   and when.

Not in scope for the first version: carving, unallocated-space search, full-text indexing
of image contents, editing or writing to evidence, cloud object storage backends (a later
driver, see §9).

## 2. Concepts

| Concept | Meaning |
|---|---|
| **Evidence item** | One file in a case's store. Either **stored** (its bytes live in Core's evidence directory) or **linked** (it stays on an evidence location and Core only records where it is and its hash). |
| **Folder** | Analyst-made folders inside a case's store (`/Host-01/Disk`, `/Firewall exports`). Pure organization: no effect on processing. |
| **Evidence location** | A read-only directory on the Core server (NFS, SMB, USB, local disk) that an admin registers and assigns to organizations. Users browse it and link or copy files from it into a case. |
| **Image** | An evidence item Core recognised as a disk image (E01, raw/dd, split raw, VMDK, VHD/VHDX, VDI, QCOW2). It gets the disk explorer and Analyse image. |
| **Custody event** | One line of the item's chain-of-custody log. Append-only. |

## 3. Getting evidence in

| Route | How | Notes |
|---|---|---|
| **Browser upload** | Chunked, resumable upload (the pattern Host Artifacts staged uploads and RAM chunked uploads already use), hashed while it arrives. Folder upload keeps relative paths. | Size limited by a per-org quota and free disk space, checked before the upload starts and again before each chunk. |
| **Collector push** | Collection upload tokens (`fut_…`) gain an "evidence store" scope: the collector's v4.4.0 upload sends its folder into `/<hostname>/<collection>` in the case's store. | Same token limits as today: one case, a time limit, one host. Write-only. |
| **Evidence location** | Browse a location, select files, choose **Link** (no copy) or **Copy into case**. | Linking is instant even for multi-terabyte images. Hash computed in a background job; the item shows "hashing" until done. |
| **API** | Same chunked endpoints with an API key. | For scripted acquisition pipelines. |

Every route ends the same way: an `EvidenceItem` with SHA-256 (and MD5/SHA-1 if the
org asks, for matching acquisition reports), size, original name and path, and a custody
event. If the uploader supplied an expected hash (acquisition log), Core compares it and
marks the item **verified** or **hash mismatch**.

For E01 images Core also reads the hash the acquisition tool stored inside the EWF
container and compares it with the image data it can read: a mismatch is shown on the item.

## 4. Storage

### 4.1 Storage sources (Settings > Evidence storage)

Stored evidence can be large and organizations often want it on drives of their own
choosing, so where it lives is not a single directory setting but a list of **storage
sources** an instance admin manages:

| Field | Meaning |
|---|---|
| Name | Shown to admins, e.g. "Internal", "Evidence array 1" |
| Path | A directory on the Core server: the default data directory or any attached drive or mount |
| Accepts new evidence | Off = existing items stay readable, nothing new is written there (draining a drive) |
| Organizations | Which organizations may store on it; empty = all |
| Reserve | Free space always left untouched (default 10 GB or 5 %, whichever is larger) |

- Core creates a default source on first use: `<data dir>/evidence-store`.
- The page shows each source's total, used and free space (from the file system) and how
  much evidence each holds. Core refuses a path inside its application directory, and a
  path that is not writable by the service user.
- **Choosing a source for a new item:** among enabled sources allowed for the case's
  organization, the one with the most free space after its reserve. An item never spans
  sources; its row records which source holds it.
- **Expanding:** attach a drive, add it as a source, and new evidence flows there; or
  raise an organization's quota (§4.3).
- Removing a source is only possible when it holds no items.

### 4.2 Layout on each source

```
<source path>/
  blobs/<org>/ab/cd/<sha256>         stored items, content-addressed, read-only (0440)
  staging/<uploadId>.partial         uploads in progress
```

- **Content-addressed blobs.** The same file pushed twice (or to two cases of the same org)
  is stored once per source. Deleting an item only removes the blob when no other item
  points at it. Deduplication never crosses organizations: the blob path includes the
  org id, so one org's upload can never tell it whether another org holds the same file.
- **Linked items** store the location id and the path relative to its root, never an
  absolute path. If the location is unmounted, the item shows **unavailable** and nothing
  else breaks.
- **Sending to analysis.** Today the analysis pipelines move a staged file into their own
  folder (`rename`). Sending a store item must not consume it: hardlink when the analysis
  folder is on the same file system, copy otherwise (with a free-space check), and for
  linked items read the file at its location. The pipelines get a small "existing file"
  input next to their upload input; their parsers do not change.

### 4.3 Quotas

- Every organization has an evidence quota; **default 500 GB**, editable per organization
  by an instance admin (any size, or unlimited), so it can be expanded at any time.
- **Everything stored counts**, processed or not: stored and extracted items, counted once
  per blob. Uploads in progress count with their full declared size, so parallel uploads
  cannot overshoot. Linked items (§5) use no Core storage and do not count.
- An upload or copy that would exceed the quota, or leave a source below its reserve, is
  refused before it starts, with how much is used and free.
- Single-organization instances without organizations use one instance-wide quota.

## 5. Evidence locations (in place, read-only)

Kogarasu lets the user type any path inside the container. On a shared server that would
expose the whole file system, so Core uses admin-registered locations:

- **Settings > Evidence locations** (instance admin): name, server path, organizations
  allowed to use it, optional note. The path must exist and must not be inside Core's own
  data or application directories.
- Every file request is resolved with `realpath` and refused unless it stays under the
  location's root (no `..`, no symlink escapes).
- Files are opened read-only (`O_RDONLY`, `O_NOFOLLOW` on the final component). Admins are
  told to mount locations read-only as well; Core shows a warning if the mount is writable.
- **Docker installs:** a location is a bind mount added to the Core and worker containers
  (`-v /mnt/evidence:/evidence:ro`), exactly Kogarasu's approach, then registered in
  Settings. **Appliance installs:** any mount point on the server.

## 6. Disk images

### 6.1 Reading images

A Python helper reads images by random access, the same way the existing parsers run
(subprocess, JSON lines on stdout):

```
image-read.py open    <item>                 -> image type, size, stored hashes, partitions, file systems
image-read.py list    <item> <part> <path> <offset> [sort] [filter]  -> one page of entries (default 500)
image-read.py stat    <item> <part> <path>   -> full metadata of one entry
image-read.py read    <item> <part> <path> <offset> <length>   -> bytes (preview, collect)
image-read.py extract <item> <profile> <out> -> files for Analyse image
```

- **Stateless paging, as in Kogarasu.** Each request opens the image, walks to one folder
  and returns one page; nothing is held open between requests, so a 4 TB image costs only
  the metadata reads of the folder shown.
- **Open cost.** Opening a large split E01 reads its section tables, which can take a
  second or more. Phase 2 measures it on real images; if folder clicks are slower than
  about 500 ms, add a small long-running image service (Python, one per worker host) that
  keeps recently used images open, with an LRU limit and idle timeout. The API stays the
  same, so the UI does not change.
- **Cached facts.** Partition table, file systems and stored hashes are saved on the image
  row after the first open, so listing a case's images never reopens them.

### 6.2 Library choice and licensing (decision needed)

Core is licensed under the **Business Source License 1.1** with a use restriction, not an
open source licence. AGPL-3.0 forbids adding restrictions, so AGPL code cannot become
part of Core's own code. Fox-IT's `dissect.target` and `dissect.fve` (what Kogarasu uses)
are AGPL-3.0-or-later.

| Option | Libraries | Licence | Coverage |
|---|---|---|---|
| **A. libyal (recommended for v1)** | Images: pyewf, pyvmdk, pyvhdi, pyqcow. Volumes: pyvsmbr, pyvsgpt, pyvslvm, pyvshadow (VSS), pybde (BitLocker). File systems: pyfsntfs, pyfsext, pyfshfs, pyfsapfs, pyfsfat | LGPL-3.0 | E01, raw, split raw, VMDK, VHD/VHDX, QCOW2; MBR, GPT, LVM, VSS; NTFS, ext2/3/4, HFS+, APFS, FAT/exFAT; BitLocker. Core already ships libyal (pyesedb, pyfsntfs, pyscca), built by `deploy/install-winartifacts-deps.sh`. VDI not covered. Several of these (libfsfat, libfsext, libfshfs, libvsgpt) are marked experimental upstream, so phase 2 tests each one on real images before enabling it. |
| **B. dissect in a separate AGPL helper** | dissect.target, dissect.fve, … | AGPL-3.0 | Broader (VDI, XFS, Btrfs, more quirks handled), pure Python, simpler to install. Only possible if the helper script is published under AGPL as a separate program and Core talks to it only over the command line/JSON, never by importing it. Needs legal confirmation. |
| C. The Sleuth Kit (pytsk3) | pytsk3 + libewf | Mixed (IPL/CPL/Apache, some GPL parts) | Mature, but adds a second stack next to libyal. |

Recommendation: **A**. It keeps everything under licences compatible with BSL, reuses the
build path Core already has, and covers the formats seen in practice. The helper's
interface (§6.1) is library-neutral, so B can be added later as an optional extra if the
licensing route is confirmed.

### 6.3 Disk explorer (UI)

- **Left:** partitions and file systems, then the folder tree (loaded per folder).
- **Main:** paged folder listing: name, size, created/modified/accessed/changed times,
  type, deleted flag (NTFS entries still in the MFT), and for NTFS the `$FILE_NAME`
  times and alternate data streams. Sort and filter by name and type. Breadcrumb, back,
  forward, up. **Go to path** box.
- **Details pane:** full metadata, NTFS record number and sequence, owner SID, the
  item's custody and where it came from.
- **Preview:** first 64 KB as text or hex; images rendered through the same sandboxed
  route as the RDP/thumbcache images (`nosniff`, `CSP: sandbox`). Never rendered as HTML.
- **Collect:** copy a file (or a folder, recursively, with a size limit) into the case's
  store under `/Collected from <image>/…`, hashed, with the image, partition, file system
  and original path recorded on the new item.
- **Download:** only through Collect (so it is hashed and logged first), and audited.
- **BitLocker:** a volume shows as locked; the analyst enters a recovery key or password.
  The key is kept in server memory for that session only (never in the database or logs),
  exactly as Kogarasu does.

### 6.4 Analyse image

1. The analyst picks an image and a profile: **Windows** (default when NTFS with
   `\Windows` is found), **Linux**, **macOS**.
2. The extract step copies the files the collector would collect, using the same lists:
   Windows = the `-WINARTIFACTS` set (hives with their logs, Amcache, `$MFT`, `$UsnJrnl:$J`,
   `$LogFile`, SRUM, Prefetch, LNK, Jump Lists, Recycle Bin, WER, BITS, scheduled tasks,
   PCA, browser databases, WebCache, RDP cache, transcripts, OpenSSH, hosts, firewall
   log, WLAN, SCCM, WSL …) plus every `.evtx`. VSS snapshots inside the image are
   offered as extra sources (libvshadow).
3. It writes them under the same folder layout the collector produces
   (`WindowsArtifacts/…`) with a `CollectionManifest` whose entries record the source as
   `image:<itemId>:<partition>:<path>` and the SHA-256 of each extracted file.
4. It then creates a Host Artifacts upload from that folder through the existing
   collector-folder path, and sends the `.evtx` files to Log Analysis. No parser changes.
5. The collection page shows **Source: disk image** with a link back to the image.

Profiles are shared code with the collectors' lists so the two never drift: one
definition file per platform, read by the extract step and checked against the collector
in a test.

## 7. Data model (sketch)

```prisma
model EvidenceLocation {
  id            String   @id @default(uuid()) @db.Uuid
  name          String
  rootPath      String   @map("root_path")
  organizations EvidenceLocationOrg[]
  enabled       Boolean  @default(true)
}

model EvidenceFolder {
  id        String  @id @default(uuid()) @db.Uuid
  caseId    String  @map("case_id") @db.Uuid
  parentId  String? @map("parent_id") @db.Uuid
  name      String
  @@unique([caseId, parentId, name])
}

model EvidenceItem {
  id             String   @id @default(uuid()) @db.Uuid
  caseId         String   @map("case_id") @db.Uuid
  organizationId String?  @map("organization_id") @db.Uuid
  folderId       String?  @map("folder_id") @db.Uuid
  name           String
  kind           String   // file | image | memory | pcap | collection
  storage        String   // stored | linked | extracted
  blobSha256     String?  @map("blob_sha256")        // stored/extracted
  locationId     String?  @map("location_id") @db.Uuid // linked
  locationPath   String?  @map("location_path")
  sizeBytes      BigInt   @map("size_bytes")
  sha256         String?
  md5            String?
  sha1           String?
  expectedHash   String?  @map("expected_hash")
  hashStatus     String   @default("pending") // pending | hashed | verified | mismatch
  derivedFromId  String?  @map("derived_from_id") @db.Uuid // collected/extracted from an image
  derivedPath    String?  @map("derived_path")              // partition + path inside it
  imageInfo      Json?    @map("image_info")                // cached partitions, file systems, stored hashes
  status         String   @default("ready") // uploading | hashing | ready | unavailable | deleted
  addedById      String   @map("added_by_id") @db.Uuid
  createdAt      DateTime @default(now()) @map("created_at")
}

model EvidenceCustodyEvent {
  id        String   @id @default(uuid()) @db.Uuid
  itemId    String   @map("item_id") @db.Uuid
  action    String   // added | linked | hashed | verified | previewed | collected | downloaded | sent_to_analysis | moved | deleted
  actorId   String?  @map("actor_id") @db.Uuid
  tokenId   String?  @map("token_id") @db.Uuid  // collector pushes
  details   Json?
  at        DateTime @default(now())
}
```

Analysis uploads (Host Artifacts, Log, PCAP, RAM) get an optional `evidenceItemId` so a
result always points back to the item it came from.

## 8. Rules that already exist and must keep working

- **Closed cases are frozen** (`guardCaseOpen`): browsing and preview only. No uploads,
  Collect, Analyse image, moves, renames or deletes (decision 4).
- **Legal hold** (Enterprise) blocks deletion: `guardDeletion()` is called on item delete.
- **Archive** (soft archive, and Enterprise archive export/retention): stored and
  extracted blobs are part of the case's export bundle; linked items are listed in the
  bundle's manifest with their location and hash, not copied.
- **Org scoping** on every route (`canAccessOrg`), and evidence locations only offered to
  their assigned organizations.
- **Upload tokens** stay write-only: a token can add items to its case's store, never
  list or read them.

## 9. Security notes

- Evidence is hostile input: no file is ever executed, opened by a viewer on the server,
  or rendered as HTML. Parsers run as the service user with the existing timeouts.
- Image parsing runs in the helper subprocess, so a crash or hang in a library on a
  malformed image cannot take the app down; timeouts per request.
- Preview and download responses: `Content-Disposition: attachment` for downloads,
  `nosniff`, `CSP: sandbox`.
- Disk-space guard: uploads, copies and extractions refuse to start when they would leave
  less than a configurable reserve free.
- Later: an S3/Azure blob driver for stored items, reusing the Enterprise archive-storage
  drivers' interface (Core would ship the local driver only).

## 10. Phases

| Phase | Delivers | Depends on |
|---|---|---|
| **1a. Evidence Store** | Storage sources and quotas (Settings), case Evidence page: folders, chunked resumable upload, hashing, expected-hash check, custody log, download, move/rename, delete with guards | — |
| **1b. Store ↔ analyses** | "Send to Host Artifacts / Log / PCAP / RAM", and each analysis upload page offering "pick from the Evidence Store or upload new" | 1a |
| **2. Locations + disk explorer** | Admin evidence locations, link/copy, image detection, `image-read.py` (libyal), explorer with preview and Collect, E01 stored-hash check | 1 |
| **3. Analyse image** | Windows profile extraction into Host Artifacts + EVTX to Log Analysis, VSS snapshots | 2 |
| **4. Collector push + more** | Upload tokens into the store, Linux/macOS profiles, BitLocker, NTFS deleted entries, image service if paging is slow | 2–3 |

Each phase ships on its own and is useful alone. The report studio design follows this
one and will cite store items and image paths as evidence sources.

## 11. Decisions (2026-12-15)

1. **Library:** libyal (option A).
2. **Storage:** admin-managed storage sources, including attached drives (§4.1); default
   quota 500 GB per organization, expandable per organization; unprocessed evidence
   counts (§4.3).
3. **Upload pages:** the analysis upload pages become "pick from the Evidence Store or
   upload new", and new uploads land in the store.
4. **Closed cases:** browsing and preview only (no Collect, Analyse image, uploads,
   moves or deletes).

## 12. As built (phases 1a and 1b, 2026-12-15)

- **Store:** `src/prisma/schema/evidence-store.prisma` (migration `20261215090000_add_evidence_store`),
  `src/lib/evidence/` (store, access, upload hashing, send), routes under `/api/cases/[id]/evidence/**`,
  `/api/evidence/**` and `/api/settings/evidence-storage/**`, pages `/cases/[id]/evidence` and
  `/settings/evidence-storage`, case-page panel. Upload sessions expire after 7 days; the hourly
  staged-upload sweep also removes abandoned evidence uploads.
- **Default source** `/var/lib/forensicator/evidence-store` (`EVIDENCE_STORE_DIR`), created by
  `deploy/install-winartifacts-deps.sh` (fresh installs and every Core update) and a Docker volume.
  Default quota `EVIDENCE_DEFAULT_QUOTA_GB` (500).
- **Closed cases:** browse, preview and download (download added: it reads, and is in the custody log).
- **Deleting a case** is refused while it holds evidence items or uploads in progress.
- **Enterprise roles** `read_only` and `auditor` can view and download, not change.
- **Send to analysis** (`src/lib/evidence/send.ts`): Log (decoder, or EVTX), PCAP, RAM (OS type)
  per item; Host Artifacts per folder of collector output (its Linux/macOS logs to Log Analysis).
  The analysis gets a hardlink to the read-only blob (a copy across file systems) in its own
  directory; each analysis's own size limits apply unchanged. `createLogUpload()`
  (`src/lib/log-analysis/create-upload.ts`) is shared with the log upload route.
- **Upload pages:** Log, PCAP and RAM offer "Upload a new file" (into the store under
  `Uploads/<analysis>/<time>/`, then sent) or "From the Evidence Store". Host Artifacts: a collector
  folder alone goes through the store the same way, a store folder can be picked; the individual
  file fields (hives, Prefetch, …) still upload directly.
- **Not done:** an `evidenceItemId` column on the analysis uploads (the link is the custody log
  entry and the upload's notes), collector `-UPLOAD CORE` pushing into the store (phase 4).

## 13. As built (phase 2, 2026-12-16)

- **Evidence locations** (`src/lib/evidence/locations.ts`, Settings > Evidence Storage > Evidence
  locations, `/api/settings/evidence-locations/**`): name, directory, organizations, note,
  enabled. Refused: `/`, system directories, the app directory, anything overlapping a storage
  source. Every access goes through `realpath` and must stay under the location's realpath;
  symlinks leading out are listed as "other" and can't be opened or linked. The settings page
  warns when the service user can write to a location.
- **Link or copy** (`POST /api/cases/[id]/evidence/from-location`): files or folders (structure
  kept), up to 5,000 files per request. Linked items (`storage: "linked"`, `locationId`,
  `locationPath`) are read in place, not counted in the quota, hashed by a background job
  (`hashStatus: pending`, hashes null until done). Copies run as jobs into the store and count
  against the quota from the moment they are queued. A linked file whose size changed is refused
  ("no longer the evidence that was linked"). Sending a linked item to an analysis gives it a
  symlink, and waits until the item is hashed.
- **Jobs** (`src/lib/evidence/jobs.ts`, `EvidenceJob`): `hash_linked`, `copy_from_location`,
  `collect`, `verify_image` on the `forensicator-evidence-jobs` queue, worker started from
  `winartifacts-staged-cleanup-worker.ts` (the overlay replaces `queues.ts`/`worker.ts`). Jobs left
  running by a restart are marked failed; queued ones are re-queued.
- **Image reader** `src/lib/evidence/image-read.py`: one process per request (`info`, `list`,
  `stat`, `read`, `extract`, `hash`), libyal only: pyewf, pyvmdk, pyvhdi, pyqcow, pyvsmbr,
  pyfsntfs/ext/fat/hfs/apfs, built by `build_libyal` in `deploy/install-winartifacts-deps.sh`
  (pinned versions and SHA-256s; rebuilt when the pin changes). Measured on the test appliance:
  about 40 ms per request on a 4-segment E01, 136 ms through the API for a 1,499-entry folder, so
  no long-running image service was needed (§6.1).
  - GPT is parsed by the helper: pyvsgpt 20260911 reports each partition's unique GUID as its
    type, so libvsgpt is not built.
  - FAT/exFAT times are decoded from the directory entry: libfsfat 20260826 converts FAT dates a
    month late. FAT12/16/32 times are local time (shown with "(local)"); exFAT times carry
    their UTC offset.
  - Segments: E01/E02… (and EAA…), .001/.002…, VMDK extents, found next to the item (same store
    folder, or same location directory; for linked images that directory is authoritative).
    Opening a later segment explains to open the first. Differencing VHD/VMDK and QCOW2 with a
    backing file are refused with a message.
- **Explorer** `/disk-analysis/[itemId]/explore?volume=&path=` (the old `/cases/[id]/evidence/explore/[itemId]` redirects): partitions (APFS
  container volumes listed under theirs), folder listing (folders of ≤ 20,000 entries sorted,
  larger ones paged in file-system order), filter, go to path, details (NTFS MFT record and
  sequence, attributes, `$FILE_NAME` times, streams; ext/HFS+ mode, owner, inode, link target),
  hex/text preview of files and streams (custody: first preview of each path per user and day),
  Collect file, stream or folder (≤ 20,000 files) into `Collected from <image>/<volume>/<path>`
  with `derivedFromId`/`derivedFrom` on each item and a `collected` event on the image.
- **Verify image:** reads the whole image data and compares with the stored MD5/SHA-1 (E01), or
  records the data's hashes; `imageVerify` on the item, custody `image_verified`,
  `image_hash_mismatch` or `image_hashed`.
- **Tested** on GPT (NTFS, ext4, FAT32), MBR (FAT16), HFS+ and exFAT volumes as raw, split raw,
  single and 4-segment E01, VMDK, VHD, VHDX and QCOW2, plus an NTFS VHDX made by Windows
  (diskpart). **Not tested on a real image:** APFS (no way to create one on Linux), BitLocker
  (refused with a message; phase 4).
- **Docker:** the image has no Python or libyal (like Host Artifacts' Python parsers), so the
  explorer reports that the image reader can't run. Locations in Docker are bind mounts added to
  the web and worker containers.

## 14. As built (phase 3, 2026-12-17)

- **Analyse image** (`POST /api/evidence/items/[itemId]/image/analyse`, job `analyse_image` in
  `src/lib/evidence/jobs.ts`): for an NTFS volume holding `\Windows\System32\config\SYSTEM` (or
  one of its shadow copies), `image-read.py extract_profile` copies what
  `src/lib/evidence/profiles/windows.json` matches into the store under
  `Analysed from <image> (<volume>) <time> UTC/`, laid out as the collector's `artifacts\`
  folder (`WindowsArtifacts/…`, `EVTX/…`). The job then calls `sendFolderToHostArtifacts()` on
  that folder and `sendToLog()` for each event log, and records the collection and log uploads in
  `EvidenceJob.result` (new column). Each extracted item has `derivedFrom` (image, volume, path);
  the image gets an `analysed` custody event. Counts against the quota like copies.
- **Profile** `profiles/windows.json`: 52 rules, one per collector artifact (registry hives with
  logs, Amcache, user hives, RegBack/Windows.old hives, Prefetch, LNK, Jump Lists, $MFT,
  $LogFile, $UsnJrnl:$J, SRUM, Search, Defender, WER, Recycle Bin, Notifications, BITS,
  Timeline, WMI repository, scheduled tasks, PCA, SetupAPI, UAL, Chromium/Firefox/WebCache,
  RDP cache, thumbcache, PowerShell transcripts, OpenSSH, hosts, firewall log, WLAN, SCCM) plus
  non-empty event logs. `scripts/check-evidence-profiles.ts` checks every destination against
  `classifyCollectorPath()` (the collector-layout mirror), replacing the planned test.
  Not extracted (as the live collector produces them, not files on disk): WMI subscriptions JSON,
  `UsnJournal_Metadata.txt`, WSL, application artifacts, sensitive browser files (cookies, Web
  Data). `$UsnJrnl:$J` is copied as its allocated extents only, like the collector's dump.
  Per-file limit 8 GB (bigger files are skipped and listed in the result).
- **Shadow copies** (libvshadow, built by `build_libyal`): listed per NTFS volume in `info`
  (`shadowCopies`), browsable in the explorer as volume `pN.sM`, analysable on their own, and
  with "also the registry hives of its shadow copies" their machine hives go in as
  `Registry/Historical/VSS<n>_<time>/` (parsed as historical hives).
- **Investigations:** the investigation ZIP intake moved into `src/lib/upload/ingest-investigation.ts`;
  `/api/investigations/upload` (browser, collector upload tokens) and the store's new
  `investigation` send target share it. The upload page offers "Upload a new file" (into
  `Uploads/Investigations/<time>/`, then sent) or "From the Evidence Store", like the other
  analyses.
- **Also fixed:** `LnkEntry.fileSize` is BIGINT (a shortcut to a file over 2 GB failed the whole
  LNK file).
- **Tested** on an NTFS VHDX made on the Windows test machine with real artifacts (`reg save` hives, Prefetch,
  LNK, Jump Lists, scheduled tasks, SetupAPI, PCA, event logs), its USN journal and one shadow
  copy: 706 files extracted, 701/701 parsed by Host Artifacts, 5 event logs in Log Analysis, the
  shadow copy's hosts file showing the content from before the snapshot. 405 s on a 2-vCPU VM.
- **Phase 4 next:** Linux/macOS profiles (map `/etc`, `/home`, `/var/log` into the
  `LinuxArtifacts/Files/` layout), BitLocker, collector push into the store, NTFS deleted entries.

## 15. As built (phase 4, 2026-12-18)

- **Collector uploads into the store** (`src/lib/evidence/collector-store.ts`, job `store_files`):
  no collector change. When `/api/investigations/upload` or `/api/host-artifacts/uploads` is
  called with an upload token (`fut_…`), what Core received is also filed under
  `Collector uploads/<hostname>/<token label>/`: the investigation ZIP (staged on a storage source
  and moved in), and every Host Artifacts file at its collector path, hive `.LOG1/.LOG2` and SQLite
  sidecars under their own names, the USN metadata text and the raw CollectionManifest. Host
  Artifacts files are hardlinked from the analysis's copy (no extra space on one file system).
  Custody actor: the token (`upload token "<label>" (fut_xxxxxx…)`). A store failure (quota,
  space) fails only that job; the collector's upload and its analyses are unaffected. Browser
  uploads already go through the store, so only token uploads do this. The responses carry
  `evidence_store: { queued, folder | reason }`.
- **Linux and macOS profiles** (`profiles/linux.json` 164 rules, `profiles/macos.json` 83 rules),
  generated from `linux_artifacts.sh` / `macos_artifacts.sh` and the collectors' `raw_log_globs`,
  into `LinuxArtifacts/Files/<abs path>` / `MacArtifacts/Files/<path as on the running Mac>`
  (`/private/etc`, `/private/var` read as `/etc`, `/var`). Not extracted: `/proc` and command
  output, the journal export, unified log exports, bodyfile, processes, the BTM database
  (Core reads `sfltool` output for it), FSEvents beyond the volume's `.fseventsd`. Analyse image
  picks the profile from the volume's detected OS (`os` in `info`: Windows by
  `\Windows\System32\config\SYSTEM`, Linux by `/etc/passwd` on ext, macOS by `/Users` with
  `/private/var` or `/Library` on HFS+/APFS).
- **LVM** (libvslvm): a partition holding an LVM physical volume (`LABELONE`) lists its logical
  volumes as `pN.lM`; browsable, collectable, analysable. Single-PV volume groups.
- **BitLocker** (libbde): a locked partition reports its encryption method and key protectors;
  `POST …/image/unlock` takes a recovery password (48 digits, any separators) or a password,
  tries it, then keeps it in Redis (BullMQ's client) AES-256-GCM-encrypted with a key derived from
  `NEXTAUTH_SECRET`, 12 h TTL (`src/lib/evidence/volume-keys.ts`); `DELETE` forgets it. The web
  server and workers both read it, so collect/analyse/verify work on unlocked volumes. Keys go to
  `image-read.py` on stdin (every request now does), never argv; never in the database, custody
  (which records only the protector kind) or logs. Cached `imageInfo` stays the locked view.
  Startup keys (.BEK) and TPM-only volumes: not supported.
- **Deleted NTFS files** (`image-read.py deleted`, `GET …/image/deleted`): unused MFT records
  with a `$FILE_NAME`, scanned 20,000 records per request, name and folder rebuilt from
  `$FILE_NAME` parent references (libfsntfs gives no name for unused records). Preview, stat and
  Collect accept `mft` instead of `path`; recovered files go under
  `Collected from <image>/<volume>/Deleted files/<folder>/`, custody "recovered deleted file".
  Data may be overwritten: the UI says so.
- **Tested:** collector token uploads on a local Core-only instance (the Enterprise test appliance
  refuses bearer tokens without a licence); Linux on ext4 in LVM with real `/etc` and logs (20
  files, 17/17 parsed, 3 logs to Log Analysis); macOS on HFS+ (7 files, 6/6 parsed); a BitLocker
  AES-XTS-128 VHDX made on Windows 11 Pro (unlock by recovery password and password, wrong key
  refused, collect via the worker, lock); a deleted file recovered with the right hash.
  APFS still untested on a real image.
- **Not done:** NTFS deleted entries' paths when the parent record was reused (shown as
  `<record n>`), multi-PV LVM, APFS/FileVault and LUKS unlocking, carving of unallocated space.

## 16. As built (outstanding items, 2026-12-16)

- **LVM read by image-read.py** (`lvm_label`, `parse_lvm_config`, `LvmView`): libvslvm (20240504
  and 20260901) fails on any volume group with more than one physical volume, so the label, the
  text metadata (circular buffer) and the segment map are read here; linear and striped segments
  across any number of physical volumes in the image (raw partitions or inside LUKS/BitLocker).
  A group is listed under its first physical volume's partition; the others say so. RAID, thin,
  snapshot and cache volumes are reported as unsupported. libvslvm is no longer built.
- **LUKS1 and LUKS2 read by image-read.py**: libluksde has no LUKS2 (the default on current
  distributions), so the headers, key slots (PBKDF2, Argon2i/Argon2id via python3-argon2), AF
  merge, digest check and sector decryption (AES-XTS-plain64, AES-CBC-ESSIV/plain64 via
  python3-cryptography) are done here. Unlocking derives the volume key once (`luks_key`); the
  volume key, not the passphrase, is what volume-keys.ts keeps, so browsing doesn't repeat the
  deliberately slow derivation (measured: 2–4 s to unlock, ~0.1 s per listing). The IV counts
  512-byte sectors even with 4 KB encryption sectors (as cryptsetup sets up dm-crypt).
- **BitLocker startup keys**: a `.BEK` file (base64 in the unlock request), written for libbde to
  a private temporary file in /dev/shm and removed at once.
- **APFS**: container and volume listing tested on a `mkapfs` container (apfsprogs); a macOS-made
  image with files is still untested.
- **Out of reach by design**: TPM-only BitLocker (the key is sealed in that machine's TPM), and
  FileVault (no test volume can be made without a Mac). Carving unallocated space needs a file
  carver, not an image reader: a separate feature.
- **Tested** on 10.0.0.7: LUKS1, LUKS2 (PBKDF2 and Argon2id), Ubuntu full-disk encryption
  (LUKS1 → LVM → ext4, then Analyse image), a 150 MB file spanning two physical volumes
  (hash matched), BitLocker unlocked with a `.BEK` made on Windows 11 Pro, APFS container.
