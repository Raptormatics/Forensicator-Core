/**
 * Where an evidence item's bytes are: a blob on a storage source (stored items) or a file
 * on an evidence location (linked items, read in place).
 */
import fs from "fs";
import type { EvidenceItem, EvidenceBlob, EvidenceStorageSource, EvidenceLocation } from "@prisma/client";
import { prisma } from "@/lib/db/prisma";
import { absolutePath } from "./store";
import { LocationError, resolveInLocation } from "./locations";

export type ItemWithFile = EvidenceItem & {
  blob?: (EvidenceBlob & { source: EvidenceStorageSource }) | null;
  location?: EvidenceLocation | null;
};

export class ItemFileError extends Error {
  constructor(message: string, readonly status = 503) { super(message); }
}

/** Absolute path of the item's bytes. Throws ItemFileError (with an HTTP status) when they
 *  can't be reached: storage unmounted, location removed or disabled, file gone. */
export async function itemFilePath(item: ItemWithFile): Promise<string> {
  if (item.storage === "linked") {
    const loc = item.location ?? (item.locationId ? await prisma.evidenceLocation.findUnique({ where: { id: item.locationId } }) : null);
    if (!loc) throw new ItemFileError("This item's evidence location has been removed.", 410);
    if (!loc.enabled) throw new ItemFileError(`The evidence location "${loc.name}" is disabled.`, 503);
    try {
      const abs = await resolveInLocation(loc, item.locationPath ?? "");
      const st = await fs.promises.stat(abs);
      if (!st.isFile()) throw new ItemFileError("The linked file is no longer a regular file.", 410);
      if (BigInt(st.size) !== item.sizeBytes) throw new ItemFileError(`The linked file has changed size on "${loc.name}" (was ${item.sizeBytes} bytes, now ${st.size}). It is no longer the evidence that was linked.`, 409);
      return abs;
    } catch (e) {
      if (e instanceof ItemFileError) throw e;
      if (e instanceof LocationError) throw new ItemFileError(e.status === 404 ? `The linked file is no longer on "${loc.name}" at ${item.locationPath}.` : e.message, e.status === 404 ? 410 : 503);
      throw e;
    }
  }
  const blob = item.blob ?? (item.blobId ? await prisma.evidenceBlob.findUnique({ where: { id: item.blobId }, include: { source: true } }) : null);
  if (!blob) throw new ItemFileError("This item has no stored bytes.", 404);
  const abs = absolutePath(blob.source, blob.relPath);
  try { await fs.promises.access(abs, fs.constants.R_OK); } catch {
    throw new ItemFileError("The stored file is not readable: its storage source may be unmounted.", 503);
  }
  return abs;
}

/** null when the item has its hashes; else why it can't be used yet. */
export function notHashedYet(item: Pick<EvidenceItem, "sha256" | "hashStatus" | "name">): string | null {
  if (item.sha256) return null;
  return item.hashStatus === "failed"
    ? `${item.name} could not be hashed. Hash it again from its details before using it.`
    : `${item.name} is still being hashed. Try again when it shows its SHA-256.`;
}
