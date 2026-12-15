/** Shared by the /api/evidence/items/[itemId]/image/** routes. */
import { NextRequest, NextResponse } from "next/server";
import { evidenceActor, itemFor } from "./access";
import { ImageError } from "./image";
import { ItemFileError } from "./item-file";

export async function loadImageItem(req: NextRequest, itemId: string, opts: { write?: boolean } = {}) {
  const who = await evidenceActor(req, opts);
  if (who instanceof NextResponse) return who;
  const loaded = await itemFor(who.actor, itemId);
  if (loaded instanceof NextResponse) return loaded;
  if (loaded.item.kind !== "disk_image") return NextResponse.json({ error: "This item is not a disk image." }, { status: 400 });
  return { who, ...loaded };
}

export function imageErrorResponse(e: unknown): NextResponse {
  if (e instanceof ImageError || e instanceof ItemFileError) return NextResponse.json({ error: e.message }, { status: e.status });
  throw e;
}

/** "p1", "whole", an APFS volume "p2.v0", a shadow copy "p2.s1", an LVM logical volume "p3.l0". */
export function volumeParam(raw: string | null): string | null {
  return raw && /^(whole|p\d{1,3}(\.[vsl]\d{1,3})?)$/.test(raw) ? raw : null;
}

/** "/Users/alice": absolute, "/" separated, no "." or "..". */
export function imagePathParam(raw: string | null): string | null {
  const p = raw ?? "/";
  if (p.length > 4096 || /\x00/.test(p)) return null;
  const parts = p.split("/").filter(Boolean);
  if (parts.some((x) => x === "." || x === "..")) return null;
  return "/" + parts.join("/");
}

/** The volume entry for an id anywhere in info: a partition, or an APFS volume, shadow copy
 *  or LVM logical volume below one. */
export type InfoVolume = {
  id: string; fs?: string | null; label?: string | null; name?: string; os?: string | null; windows?: boolean; locked?: boolean;
  shadowCopies?: InfoVolume[]; logicalVolumes?: InfoVolume[]; apfsVolumes?: InfoVolume[]; bitlocker?: { locked: boolean } | null;
};
export function findVolume(volumes: InfoVolume[], id: string): { volume: InfoVolume; parent: InfoVolume | null } | null {
  for (const v of volumes) {
    if (v.id === id) return { volume: v, parent: null };
    for (const sub of [...(v.shadowCopies ?? []), ...(v.logicalVolumes ?? []), ...(v.apfsVolumes ?? [])]) {
      if (sub.id === id) return { volume: sub, parent: v };
    }
  }
  return null;
}
