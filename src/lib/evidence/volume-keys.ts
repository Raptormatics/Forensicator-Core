/**
 * BitLocker keys entered to unlock a volume of a disk image. Never stored in the database
 * or written to logs: kept in Redis, encrypted (AES-256-GCM, key derived from
 * NEXTAUTH_SECRET), for KEY_TTL_SECONDS, shared by the web server and the workers (which
 * collect and analyse from unlocked volumes). Locking the image forgets them at once.
 * Keys reach image-read.py on its standard input, never on its command line.
 */
import crypto from "crypto";
import { evidenceRedis } from "./jobs";

export const KEY_TTL_SECONDS = 12 * 60 * 60;
/** BitLocker: recoveryPassword, password or startupKey (a .BEK file, base64). LUKS: volumeKey
 *  (hex), derived from the passphrase once at unlock; the passphrase itself is not kept. */
export type VolumeKey = { recoveryPassword?: string; password?: string; startupKey?: string; volumeKey?: string };

function secretKey(): Buffer {
  const secret = process.env.NEXTAUTH_SECRET;
  if (!secret) throw new Error("NEXTAUTH_SECRET is not set: BitLocker keys can't be kept.");
  return crypto.createHash("sha256").update(`forensicator:evidence-volume-keys:${secret}`).digest();
}

/** The commands used here, on BullMQ's ioredis client (its own type declares only a few). */
type Redis = {
  get(k: string): Promise<string | null>;
  set(k: string, v: string, mode: "EX", seconds: number): Promise<unknown>;
  del(k: string): Promise<number>;
  ttl(k: string): Promise<number>;
};
const redis = async () => (await evidenceRedis()) as unknown as Redis;

const redisKey = (itemId: string) => `forensicator:evidence:volume-keys:${itemId}`;

function seal(value: unknown): string {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", secretKey(), iv);
  const data = Buffer.concat([c.update(JSON.stringify(value), "utf8"), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), data]).toString("base64");
}

function open(sealed: string): unknown {
  const buf = Buffer.from(sealed, "base64");
  const d = crypto.createDecipheriv("aes-256-gcm", secretKey(), buf.subarray(0, 12));
  d.setAuthTag(buf.subarray(12, 28));
  return JSON.parse(Buffer.concat([d.update(buf.subarray(28)), d.final()]).toString("utf8"));
}

/** Keys for an image's volumes: { "p2": { recoveryPassword } }. Empty when none or expired. */
export async function volumeKeys(itemId: string): Promise<Record<string, VolumeKey>> {
  try {
    const r = await redis();
    const sealed = await r.get(redisKey(itemId));
    return sealed ? (open(sealed) as Record<string, VolumeKey>) : {};
  } catch {
    return {};
  }
}

export async function setVolumeKey(itemId: string, volume: string, key: VolumeKey): Promise<void> {
  const keys = await volumeKeys(itemId);
  keys[volume] = key;
  const r = await redis();
  await r.set(redisKey(itemId), seal(keys), "EX", KEY_TTL_SECONDS);
}

export async function forgetVolumeKeys(itemId: string): Promise<void> {
  const r = await redis();
  await r.del(redisKey(itemId));
}

export async function volumeKeysExpireIn(itemId: string): Promise<number | null> {
  try {
    const ttl = await (await redis()).ttl(redisKey(itemId));
    return ttl > 0 ? ttl : null;
  } catch {
    return null;
  }
}

/** Recovery passwords are 48 digits in 8 groups of 6; spaces or no separators are accepted. */
export function normalizeRecoveryPassword(raw: string): string | null {
  const digits = raw.replace(/[^0-9]/g, "");
  if (digits.length !== 48) return null;
  return digits.match(/.{6}/g)!.join("-");
}
