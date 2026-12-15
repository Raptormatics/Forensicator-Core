/**
 * Evidence locations: read-only directories on the server (NFS/SMB/USB mounts, local disks)
 * that an instance administrator registers in Settings > Evidence Storage. Users browse
 * them from a case and link files (read in place) or copy them into the case's store.
 *
 * Every path is resolved with realpath and must stay under the location's own realpath, so
 * neither "..", nor a symlink inside the location, can reach anything outside it.
 */
import fs from "fs";
import path from "path";
import { prisma } from "@/lib/db/prisma";
import type { EvidenceLocation } from "@prisma/client";

export class LocationError extends Error {
  constructor(message: string, readonly status = 400) { super(message); }
}

const SYSTEM_DIRS = ["/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/root", "/run", "/sbin", "/sys", "/usr", "/var/log", "/var/lib/postgresql", "/var/lib/redis"];

/** An absolute, normalized, existing directory that is not a system location, the app
 *  directory, or (inside or above) an Evidence Store storage source. */
export async function validateLocationPath(raw: unknown): Promise<{ ok: true; path: string } | { ok: false; error: string }> {
  const p = typeof raw === "string" ? raw.trim() : "";
  if (!p || !path.isAbsolute(p)) return { ok: false, error: "Enter an absolute directory path on the Core server, e.g. /mnt/evidence." };
  const stripped = p.length > 1 ? p.replace(/\/+$/, "") : p;
  if (path.resolve(stripped) !== stripped) return { ok: false, error: "Use a normalized path (no '..', '.' or repeated slashes)." };
  if (stripped === "/") return { ok: false, error: "The whole file system can't be a location; use the directory or mount point that holds the evidence." };
  let real: string;
  try {
    real = await fs.promises.realpath(stripped);
    if (!(await fs.promises.stat(real)).isDirectory()) return { ok: false, error: "That is not a directory." };
    await fs.promises.access(real, fs.constants.R_OK | fs.constants.X_OK);
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    return { ok: false, error: code === "ENOENT" ? "That directory does not exist on the Core server." : `The Forensicator service user can't read that directory (${code ?? e}).` };
  }
  const inside = (child: string, parent: string) => child === parent || child.startsWith(parent + path.sep);
  for (const sys of SYSTEM_DIRS) {
    if (inside(real, sys)) return { ok: false, error: `${sys} is a system location; use a dedicated directory or mount point.` };
  }
  const appDir = path.resolve(process.cwd());
  if (inside(real, appDir) || inside(appDir, real)) return { ok: false, error: `A location can't be inside or above the application directory (${appDir}).` };
  const sources = await prisma.evidenceStorageSource.findMany({ select: { path: true, name: true } });
  for (const s of sources) {
    if (inside(real, s.path) || inside(s.path, real)) return { ok: false, error: `A location can't overlap the Evidence Store storage source "${s.name}" (${s.path}).` };
  }
  return { ok: true, path: real };
}

/** Whether the service user could write there: a location should be mounted read-only. */
export async function locationWritable(rootPath: string): Promise<boolean> {
  try { await fs.promises.access(rootPath, fs.constants.W_OK); return true; } catch { return false; }
}

export function locationAllowed(loc: Pick<EvidenceLocation, "organizationIds" | "enabled">, organizationId: string | null): boolean {
  return loc.enabled && (loc.organizationIds.length === 0 || (!!organizationId && loc.organizationIds.includes(organizationId)));
}

/** Locations a case's organization may use. */
export async function locationsForCase(organizationId: string | null) {
  const all = await prisma.evidenceLocation.findMany({ where: { enabled: true }, orderBy: { name: "asc" } });
  return all.filter((l) => locationAllowed(l, organizationId));
}

/** "a/b/c" (no leading slash, no "." or ".."), or "" for the root. */
export function cleanRelPath(raw: unknown): string {
  if (raw === undefined || raw === null || raw === "" || raw === "/") return "";
  if (typeof raw !== "string") throw new LocationError("Invalid path.");
  const parts = raw.split("/").filter((p) => p !== "" && p !== ".");
  if (parts.some((p) => p === ".." || /[\x00]/.test(p))) throw new LocationError("Paths can't contain '..'.");
  return parts.join("/");
}

/** The real absolute path of `rel` under the location; refuses anything resolving outside it. */
export async function resolveInLocation(loc: Pick<EvidenceLocation, "rootPath">, rel: string): Promise<string> {
  const root = await fs.promises.realpath(loc.rootPath).catch(() => {
    throw new LocationError("The location's directory is not available on the server (is it mounted?).", 503);
  });
  const joined = path.resolve(root, cleanRelPath(rel));
  let real: string;
  try {
    real = await fs.promises.realpath(joined);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") throw new LocationError(`Not found: ${rel || "/"}`, 404);
    throw new LocationError(`Can't read ${rel || "/"} (${(e as NodeJS.ErrnoException).code ?? e}).`, 503);
  }
  if (real !== root && !real.startsWith(root + path.sep)) throw new LocationError("That path leads outside the location.", 403);
  return real;
}

export type LocationEntry = { name: string; type: "dir" | "file" | "other"; size: string; modified: string | null };

/** One page of a directory, folders first, then by name. Symlinks are followed only when
 *  they stay inside the location; others are listed as "other" and can't be opened. */
export async function browseLocation(loc: EvidenceLocation, rel: string, offset = 0, limit = 500): Promise<{ path: string; total: number; entries: LocationEntry[] }> {
  const dir = await resolveInLocation(loc, rel);
  const root = await fs.promises.realpath(loc.rootPath);
  const st = await fs.promises.stat(dir);
  if (!st.isDirectory()) throw new LocationError("Not a folder.");
  const names = (await fs.promises.readdir(dir)).sort((a, b) => a.localeCompare(b, undefined, { sensitivity: "base", numeric: true }));
  const entries: LocationEntry[] = [];
  for (const name of names) {
    const full = path.join(dir, name);
    let type: LocationEntry["type"] = "other";
    let size = BigInt(0);
    let modified: string | null = null;
    try {
      const real = await fs.promises.realpath(full);
      if (real === root || real.startsWith(root + path.sep)) {
        const s = await fs.promises.stat(real, { bigint: true });
        type = s.isDirectory() ? "dir" : s.isFile() ? "file" : "other";
        size = s.isFile() ? s.size : BigInt(0);
        modified = new Date(Number(s.mtimeMs)).toISOString();
      }
    } catch { /* unreadable or dangling: listed as "other" */ }
    entries.push({ name, type, size: size.toString(), modified });
  }
  entries.sort((a, b) => (a.type === "dir" ? 0 : 1) - (b.type === "dir" ? 0 : 1));
  const start = Math.max(0, offset);
  return { path: cleanRelPath(rel), total: entries.length, entries: entries.slice(start, start + Math.min(Math.max(limit, 1), 2000)) };
}

/** Every regular file under `rel` (itself if a file), as paths relative to the location,
 *  up to `max` files. */
export async function filesUnder(loc: EvidenceLocation, rel: string, max: number): Promise<{ rel: string; size: bigint }[]> {
  const root = await fs.promises.realpath(loc.rootPath);
  const start = await resolveInLocation(loc, rel);
  const out: { rel: string; size: bigint }[] = [];
  const seen = new Set<string>();
  const walk = async (abs: string) => {
    if (seen.has(abs)) return; // a symlink back to a folder already walked
    seen.add(abs);
    const s = await fs.promises.stat(abs, { bigint: true });
    if (s.isFile()) {
      out.push({ rel: path.relative(root, abs), size: s.size });
      if (out.length > max) throw new LocationError(`More than ${max} files selected; choose fewer or a smaller folder.`);
      return;
    }
    if (!s.isDirectory()) return;
    for (const name of (await fs.promises.readdir(abs)).sort()) {
      const real = await fs.promises.realpath(path.join(abs, name)).catch(() => null);
      if (real && real.startsWith(root + path.sep)) await walk(real);
    }
  };
  await walk(start);
  return out;
}
