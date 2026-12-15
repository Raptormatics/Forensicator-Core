/**
 * Browser side of the Evidence Store's resumable upload (no server imports). Sends a file in
 * chunks to the routes under /api/evidence/uploads/**, retrying network errors with backoff
 * and following the server's expected offset after a 409, so an interrupted upload (closed
 * tab, dropped link, server restart) continues from the last byte the server confirmed.
 */

export type UploadProgress = { sent: number; total: number };

export class UploadError extends Error {
  constructor(message: string, readonly fatal: boolean) { super(message); }
}

async function json(res: Response): Promise<Record<string, unknown>> {
  return res.json().catch(() => ({}));
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export async function startUpload(caseId: string, file: File, opts: { folderId: string | null; relativePath?: string | null; expectedHash?: string | null }): Promise<{ uploadId: string; chunkSize: number }> {
  const res = await fetch(`/api/cases/${caseId}/evidence/uploads`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ filename: file.name, totalBytes: file.size, folderId: opts.folderId, relativePath: opts.relativePath || null, expectedHash: opts.expectedHash || null }),
  });
  const body = await json(res);
  if (!res.ok) throw new UploadError(String(body.error ?? `Could not start the upload (HTTP ${res.status}).`), true);
  return { uploadId: String(body.uploadId), chunkSize: Number(body.chunkSize) };
}

export async function uploadStatus(uploadId: string): Promise<{ receivedBytes: number; totalBytes: number; status: string }> {
  const res = await fetch(`/api/evidence/uploads/${uploadId}`);
  const body = await json(res);
  if (!res.ok) throw new UploadError(String(body.error ?? `HTTP ${res.status}`), true);
  return { receivedBytes: Number(body.receivedBytes), totalBytes: Number(body.totalBytes), status: String(body.status) };
}

export async function cancelUpload(uploadId: string): Promise<void> {
  await fetch(`/api/evidence/uploads/${uploadId}`, { method: "DELETE" }).catch(() => {});
}

/**
 * Sends `file` from wherever the server says it got to, then completes the upload.
 * Returns the created item id.
 */
export async function sendFile(
  uploadId: string,
  file: File,
  chunkSize: number,
  onProgress: (p: UploadProgress) => void,
  signal: AbortSignal,
): Promise<string> {
  let offset = (await uploadStatus(uploadId)).receivedBytes;
  let failures = 0;
  onProgress({ sent: offset, total: file.size });

  while (offset < file.size) {
    if (signal.aborted) throw new UploadError("Cancelled", true);
    const end = Math.min(offset + chunkSize, file.size);
    let res: Response;
    try {
      res = await fetch(`/api/evidence/uploads/${uploadId}/chunk?offset=${offset}`, {
        method: "PUT",
        headers: { "content-type": "application/octet-stream" },
        body: file.slice(offset, end),
        signal,
      });
    } catch (e) {
      if (signal.aborted) throw new UploadError("Cancelled", true);
      if (++failures > 8) throw new UploadError(`Network error: ${(e as Error).message}. Resume the upload to continue.`, false);
      await sleep(Math.min(30_000, 1000 * 2 ** failures));
      continue;
    }
    const body = await json(res);
    if (res.status === 409 && body.expectedOffset !== undefined) {
      offset = Number(body.expectedOffset);
      continue;
    }
    if (!res.ok) {
      const retryable = res.status >= 500 || res.status === 429 || res.status === 408;
      if (!retryable || ++failures > 8) throw new UploadError(String(body.error ?? `HTTP ${res.status}`), !retryable);
      await sleep(Math.min(30_000, 1000 * 2 ** failures));
      offset = (await uploadStatus(uploadId).catch(() => ({ receivedBytes: offset }))).receivedBytes;
      continue;
    }
    failures = 0;
    offset = Number(body.receivedBytes);
    onProgress({ sent: offset, total: file.size });
  }

  for (let attempt = 0; ; attempt++) {
    const res = await fetch(`/api/evidence/uploads/${uploadId}/complete`, { method: "POST", signal }).catch(() => null);
    const body = res ? await json(res) : {};
    if (res?.ok) return String((body.item as { id?: string } | undefined)?.id ?? "");
    if (res && res.status < 500) throw new UploadError(String(body.error ?? `HTTP ${res.status}`), true);
    if (attempt >= 4) throw new UploadError("The server could not finish the upload. Resume it to try again.", false);
    await sleep(2000 * (attempt + 1));
  }
}

export function formatBytes(n: number | string | bigint): string {
  let v = Number(n);
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return `${v >= 100 || i === 0 ? v.toFixed(0) : v.toFixed(1)} ${units[i]}`;
}

// ── Store → analyses ─────────────────────────────────────────────────────────

export type SendResponse = { target: string; uploadId: string; href: string; detail?: string; summary?: unknown };

async function post(url: string, body: unknown): Promise<SendResponse> {
  const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  const data = await json(res);
  if (!res.ok) throw new UploadError(String(data.error ?? `HTTP ${res.status}`), true);
  return data as unknown as SendResponse;
}

/** Sends a stored item to Log ("log"), PCAP ("pcap") or RAM ("ram") Analysis. */
export function sendItem(itemId: string, body: { target: "log" | "pcap" | "ram" | "investigation"; sourceType?: string; osType?: string; hostname?: string; assetName?: string; ipAddress?: string; notes?: string; title?: string; description?: string; tags?: string[] }): Promise<SendResponse> {
  return post(`/api/evidence/items/${itemId}/send`, body);
}

/** Sends a store folder of collector output to Host Artifacts (its logs to Log Analysis). */
export function sendFolder(caseId: string, folderId: string | null, body: { hostname?: string; notes?: string }): Promise<SendResponse> {
  return post(`/api/cases/${caseId}/evidence/send-host-artifacts`, { folderId, ...body });
}

/** Uploads one file into the case's store (folders in `relativePath` are created) and
 *  returns the new item's id. Used by the analysis upload pages, so new files land in the
 *  store first. */
export async function uploadToStore(caseId: string, file: File, relativePath: string | null, onProgress: (p: UploadProgress) => void, signal: AbortSignal): Promise<string> {
  const { uploadId, chunkSize } = await startUpload(caseId, file, { folderId: null, relativePath });
  try {
    return await sendFile(uploadId, file, chunkSize, onProgress, signal);
  } catch (e) {
    if (signal.aborted || (e instanceof UploadError && e.fatal)) await cancelUpload(uploadId);
    throw e;
  }
}

/** The id of the store folder at `/a/b` (as created by an upload's relativePath), or null. */
export async function folderIdByPath(caseId: string, folderPath: string): Promise<string | null> {
  const res = await fetch(`/api/cases/${caseId}/evidence/folders`);
  const data = (await json(res)) as { folders?: { id: string; path: string }[] };
  return data.folders?.find((f) => f.path === folderPath)?.id ?? null;
}

/** "Uploads/Log Analysis/2026-12-15 10-04-05/<name>": where an analysis page's new upload goes. */
export function uploadsPath(analysis: string, name: string): string {
  const d = new Date();
  const stamp = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")} ${String(d.getHours()).padStart(2, "0")}-${String(d.getMinutes()).padStart(2, "0")}-${String(d.getSeconds()).padStart(2, "0")}`;
  return `Uploads/${analysis}/${stamp}/${name}`;
}
