/** Validates the editable fields of a storage source (name, organizations, reserve, accepts new). */
import { prisma } from "@/lib/db/prisma";

const GB = 1024 ** 3;

export type SourceInput = { name?: string; organizationIds?: string[]; reserveBytes?: bigint | null; acceptsNew?: boolean };

export async function parseSourceInput(body: Record<string, unknown> | null, creating: boolean): Promise<SourceInput | { error: string }> {
  const out: SourceInput = {};
  if (creating || body?.name !== undefined) {
    const name = typeof body?.name === "string" ? body.name.trim() : "";
    if (!name || name.length > 100) return { error: "Give the source a name (up to 100 characters)." };
    out.name = name;
  }
  if (body?.organizationIds !== undefined) {
    const ids = body.organizationIds;
    if (!Array.isArray(ids) || ids.some((i) => typeof i !== "string")) return { error: "organizationIds must be a list of organization ids." };
    const found = ids.length ? await prisma.organization.count({ where: { id: { in: ids as string[] } } }) : 0;
    if (found !== new Set(ids).size) return { error: "Unknown organization in organizationIds." };
    out.organizationIds = [...new Set(ids as string[])];
  }
  if (body?.reserveGb !== undefined) {
    if (body.reserveGb === null || body.reserveGb === "") out.reserveBytes = null;
    else {
      const gb = Number(body.reserveGb);
      if (!Number.isFinite(gb) || gb < 0 || gb > 1_000_000) return { error: "The reserve must be a number of GB (0 or more), or empty for the automatic reserve." };
      out.reserveBytes = BigInt(Math.round(gb * GB));
    }
  }
  if (body?.acceptsNew !== undefined) {
    if (typeof body.acceptsNew !== "boolean") return { error: "acceptsNew must be true or false." };
    out.acceptsNew = body.acceptsNew;
  }
  return out;
}
