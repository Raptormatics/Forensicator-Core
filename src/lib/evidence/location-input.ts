/** Validates the editable fields of an evidence location (name, organizations, note, enabled). */
import { prisma } from "@/lib/db/prisma";

export type LocationInput = { name?: string; organizationIds?: string[]; note?: string | null; enabled?: boolean };

export async function parseLocationInput(body: Record<string, unknown> | null, creating: boolean): Promise<LocationInput | { error: string }> {
  const out: LocationInput = {};
  if (creating || body?.name !== undefined) {
    const name = typeof body?.name === "string" ? body.name.trim() : "";
    if (!name || name.length > 100) return { error: "Give the location a name (up to 100 characters)." };
    out.name = name;
  }
  if (body?.organizationIds !== undefined) {
    const ids = body.organizationIds;
    if (!Array.isArray(ids) || ids.some((i) => typeof i !== "string")) return { error: "organizationIds must be a list of organization ids." };
    const found = ids.length ? await prisma.organization.count({ where: { id: { in: ids as string[] } } }) : 0;
    if (found !== new Set(ids).size) return { error: "Unknown organization in organizationIds." };
    out.organizationIds = [...new Set(ids as string[])];
  }
  if (body?.note !== undefined) {
    if (body.note !== null && typeof body.note !== "string") return { error: "note must be text." };
    out.note = typeof body.note === "string" && body.note.trim() ? body.note.trim().slice(0, 500) : null;
  }
  if (body?.enabled !== undefined) {
    if (typeof body.enabled !== "boolean") return { error: "enabled must be true or false." };
    out.enabled = body.enabled;
  }
  return out;
}
