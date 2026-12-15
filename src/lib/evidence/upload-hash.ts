/**
 * Running SHA-256, SHA-1 and MD5 for each Evidence Store upload in progress. Acquisition
 * logs quote any of the three, and computing them as chunks arrive avoids re-reading a
 * multi-hundred-GB image at the end.
 *
 * Same model as src/lib/shared/chunked-upload-state.ts (single long-running process, chunk
 * handling serialized per upload with its withSessionLock()), with one addition: the state
 * remembers how many bytes it has hashed, and is rebuilt from the bytes on disk whenever that
 * differs from the upload's receivedBytes — after a restart, or after a chunk whose database
 * update failed and is being retried.
 */
import fs from "fs";
import crypto from "crypto";

export type Hashers = {
  sha256: crypto.Hash; sha1: crypto.Hash; md5: crypto.Hash;
  /** Bytes hashed so far. */
  bytes: bigint;
  update(buf: Buffer): void;
};

const state = new Map<string, Hashers>();

function fresh(): Hashers {
  const h: Hashers = {
    sha256: crypto.createHash("sha256"), sha1: crypto.createHash("sha1"), md5: crypto.createHash("md5"),
    bytes: BigInt(0),
    update(buf: Buffer) { h.sha256.update(buf); h.sha1.update(buf); h.md5.update(buf); h.bytes += BigInt(buf.length); },
  };
  return h;
}

export function startHashers(uploadId: string): void {
  state.set(uploadId, fresh());
}

export function dropHashers(uploadId: string): void {
  state.delete(uploadId);
}

export async function hashersFor(uploadId: string, partialPath: string, receivedBytes: bigint): Promise<Hashers> {
  const existing = state.get(uploadId);
  if (existing && existing.bytes === receivedBytes) return existing;
  const h = fresh();
  if (receivedBytes > BigInt(0)) {
    await new Promise<void>((resolve, reject) => {
      const stream = fs.createReadStream(partialPath, { start: 0, end: Number(receivedBytes) - 1 });
      stream.on("data", (chunk) => h.update(chunk as Buffer));
      stream.on("end", resolve);
      stream.on("error", reject);
    });
  }
  state.set(uploadId, h);
  return h;
}
