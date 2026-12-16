/** Server side of exporting: the masking rules a case can use, and rendering a model in a format. */
import { prisma } from "@/lib/db/prisma";
import type { AuthActor } from "@/lib/auth/api-guard";
import type { ExportFormat, ExportModel } from "./export-model";
import type { MaskKind, MaskRule } from "./mask";
import { reportPdf } from "./pdf";
import { reportDocx } from "./docx";
import { reportHtml } from "./html";
import { reportMarkdown } from "./markdown";

export type ScopedRule = MaskRule & { scope: "case" | "organization"; createdAt: Date };

/** The case's own rules and its organization's rules. */
export async function rulesForCase(kase: { id: string; organizationId: string | null }): Promise<ScopedRule[]> {
  const rows = await prisma.reportMaskRule.findMany({
    where: { OR: [{ caseId: kase.id }, { caseId: null, organizationId: kase.organizationId }] },
    orderBy: { createdAt: "asc" },
  });
  return rows.map((r) => ({ id: r.id, find: r.find, replace: r.replace, kind: r.kind as MaskKind, caseSensitive: r.caseSensitive, scope: r.caseId ? "case" : "organization", createdAt: r.createdAt }));
}

/** Rules by id, only among those the case can use; null when an id is not one of them. */
export async function pickRules(kase: { id: string; organizationId: string | null }, ids: string[]): Promise<ScopedRule[] | null> {
  if (!ids.length) return [];
  const all = await rulesForCase(kase);
  const picked = all.filter((r) => ids.includes(r.id));
  return picked.length === new Set(ids).size ? picked : null;
}

/** Organization-wide rules: in Core everyone manages them; with Enterprise roles, admins only. */
export function canManageOrgRules(actor: AuthActor): boolean {
  const role = (actor as AuthActor & { role?: string }).role;
  return role === undefined || role === "org_admin" || role === "platform_admin";
}

export async function render(format: ExportFormat, m: ExportModel, letterheadDocx: Buffer | null): Promise<Buffer> {
  switch (format) {
    case "pdf": return reportPdf(m);
    case "docx": return reportDocx(m, letterheadDocx);
    case "html": return Buffer.from(reportHtml(m), "utf8");
    case "md": return Buffer.from(reportMarkdown(m), "utf8");
  }
}
