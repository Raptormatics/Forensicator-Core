/**
 * POST   /api/evidence/items/[itemId]/image/unlock { volume, recoveryPassword? | password? | startupKey? }
 *        Unlock an encrypted volume of the image: BitLocker (recovery password, password, or a
 *        startup key: the .BEK file, base64) or LUKS1/LUKS2 (passphrase, sent as password; its
 *        derived volume key is what is kept, not the passphrase). The key is tried first, then kept in Redis,
 *        encrypted, for 12 hours (src/lib/evidence/volume-keys.ts); never in the database or
 *        the logs. The custody log records that the volume was unlocked and with which kind
 *        of key, not the key. Allowed on closed cases (browsing needs it).
 * DELETE /api/evidence/items/[itemId]/image/unlock — lock again: forget every key of the image.
 */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { jsonSafe } from "@/lib/evidence/access";
import { imageRequestFor, runImageRead } from "@/lib/evidence/image";
import { imageErrorResponse, loadImageItem } from "@/lib/evidence/image-route";
import { logCustody } from "@/lib/evidence/store";
import { forgetVolumeKeys, normalizeRecoveryPassword, setVolumeKey, volumeKeys, type VolumeKey } from "@/lib/evidence/volume-keys";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ itemId: string }> };
type Vol = { id: string; fs?: string | null; bitlocker?: { locked: boolean } | null; luks?: { locked: boolean } | null; error?: string };

export async function POST(req: NextRequest, props: Params) {
  const { itemId } = await props.params;
  const l = await loadImageItem(req, itemId);
  if (l instanceof NextResponse) return l;
  const body = await req.json().catch(() => ({}));
  const volume = typeof body?.volume === "string" && /^(whole|p\d{1,3})$/.test(body.volume) ? body.volume : null;
  if (!volume) return NextResponse.json({ error: "Choose the BitLocker volume." }, { status: 400 });
  let key: VolumeKey;
  let kind: string;
  if (typeof body?.recoveryPassword === "string" && body.recoveryPassword.trim()) {
    const rp = normalizeRecoveryPassword(body.recoveryPassword);
    if (!rp) return NextResponse.json({ error: "A recovery password is 48 digits (8 groups of 6)." }, { status: 400 });
    key = { recoveryPassword: rp }; kind = "recovery password";
  } else if (typeof body?.startupKey === "string" && body.startupKey) {
    const raw = Buffer.from(body.startupKey, "base64");
    if (raw.length < 32 || raw.length > 8192) return NextResponse.json({ error: "That is not a BitLocker startup key (.BEK) file." }, { status: 400 });
    key = { startupKey: raw.toString("base64") }; kind = "startup key";
  } else if (typeof body?.password === "string" && body.password) {
    key = { password: body.password.slice(0, 1024) }; kind = "password";
  } else {
    return NextResponse.json({ error: "Enter the recovery password, password or passphrase, or choose the startup key file." }, { status: 400 });
  }
  try {
    const image = await imageRequestFor(l.item);
    const keys = { ...(await volumeKeys(l.item.id)), [volume]: key };
    const info = await runImageRead({ cmd: "info", image: { ...image, keys } }, { timeoutMs: 300_000 }) as { volumes: Vol[] };
    const v = info.volumes.find((x) => x.id === volume);
    const enc = v?.bitlocker ? "BitLocker" : v?.luks ? "LUKS" : null;
    if (!v || !enc) return NextResponse.json({ error: "That volume is not BitLocker- or LUKS-encrypted." }, { status: 400 });
    if (enc === "LUKS") kind = "passphrase";
    if ((v.bitlocker ?? v.luks)!.locked) {
      await logCustody(prisma, { itemId: l.item.id, caseId: l.kase.id, action: "bitlocker_unlock_failed", actor: l.who.custody, details: { volume, encryption: enc, with: kind } });
      return NextResponse.json({ error: v.error ?? "The key did not unlock this volume." }, { status: 422 });
    }
    // LUKS: keep the derived volume key, not the passphrase (deriving it again on every
    // request would take seconds and, with Argon2, most of a gigabyte of memory).
    if (enc === "LUKS") {
      const k = await runImageRead({ cmd: "luks_key", image: { ...image, keys: { [volume]: key } }, volume }, { timeoutMs: 300_000 }) as { volumeKey: string };
      key = { volumeKey: k.volumeKey };
    }
    await setVolumeKey(l.item.id, volume, key);
    await logCustody(prisma, { itemId: l.item.id, caseId: l.kase.id, action: "bitlocker_unlocked", actor: l.who.custody, details: { volume, encryption: enc, with: kind, fileSystem: v.fs } });
    return NextResponse.json(jsonSafe({ ok: true, volume, fs: v.fs }));
  } catch (e) {
    return imageErrorResponse(e);
  }
}

export async function DELETE(req: NextRequest, props: Params) {
  const { itemId } = await props.params;
  const l = await loadImageItem(req, itemId);
  if (l instanceof NextResponse) return l;
  const had = Object.keys(await volumeKeys(l.item.id));
  await forgetVolumeKeys(l.item.id);
  if (had.length) await logCustody(prisma, { itemId: l.item.id, caseId: l.kase.id, action: "bitlocker_locked", actor: l.who.custody, details: { volumes: had } });
  return NextResponse.json({ ok: true });
}
