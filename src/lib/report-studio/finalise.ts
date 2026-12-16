/**
 * Finalising a report: its latest revision becomes version n, locked. The PDF and Word exports
 * are generated (no DRAFT marking, the organisation's default letterhead) and stored in the
 * case's Evidence Store under Reports/<title>/Version n (revision r)/, hashed, with a chain of
 * custody. Every evidence item the report cites gets a "cited in a final report" custody event.
 *
 * Live tables are not refreshed: the final report shows the rows the revision showed.
 */
import fs from "fs";
import path from "path";
import crypto from "crypto";
import { Prisma } from "@prisma/client";
import { prisma } from "@/lib/db/prisma";
import type { AuthActor } from "@/lib/auth/api-guard";
import { chooseSource, logCustody, quotaProblem, scopeOf, type CustodyActor } from "@/lib/evidence/store";
import { ensureFolders, finalizeStoredItem } from "@/lib/evidence/finalize";
import { exportFileName, loadExportModel, type ExportFormat } from "./export-model";
import { render } from "./export-run";
import { loadLetterhead } from "./letterhead";

type ReportRow = { id: string; caseId: string; organizationId: string | null; title: string; status: string; language?: string; latestRevision: number; workingContent: unknown; workingBase: number | null; createdById: string };
type CaseRow = { id: string; caseSeq: number; organizationId: string | null };

export type FinaliseResult =
  | { ok: true; version: number; revision: number; folderId: string | null; items: { id: string; name: string; format: ExportFormat; sha256: string }[]; cited: number }
  | { ok: false; status: number; error: string; code?: string };

const FORMATS: ExportFormat[] = ["pdf", "docx"];
const hashesOf = (b: Buffer) => ({
  sha256: crypto.createHash("sha256").update(b).digest("hex"),
  sha1: crypto.createHash("sha1").update(b).digest("hex"),
  md5: crypto.createHash("md5").update(b).digest("hex"),
});

/** fromStatuses: what the report may be in (Core: draft; Enterprise approval: in_review). */
export async function finaliseReport(opts: {
  report: ReportRow; kase: CaseRow; actor: AuthActor; custody: CustodyActor;
  fromStatuses?: string[]; approvedById?: string | null; note?: string | null;
}): Promise<FinaliseResult> {
  const { report, kase, actor, custody } = opts;
  const from = opts.fromStatuses ?? ["draft"];
  if (report.latestRevision < 1) return { ok: false, status: 409, error: "Save a revision before finalising." };
  if (report.workingContent && report.workingBase === report.latestRevision) {
    return { ok: false, status: 409, code: "unsaved_edits", error: "The report has edits that are not saved as a revision. Save a revision first: the final report is a saved revision." };
  }
  const revision = report.latestRevision;

  // Claim it: one finalisation at a time, and only of the revision the user saw.
  const claim = await prisma.caseReport.updateMany({ where: { id: report.id, status: { in: from }, latestRevision: revision }, data: { status: "finalising" } });
  if (claim.count === 0) return { ok: false, status: 409, error: "The report changed (a newer revision, or someone else is finalising it). Reload and try again." };
  const restore = () => prisma.caseReport.update({ where: { id: report.id }, data: { status: report.status } }).catch(() => {});

  const staged: string[] = [];
  try {
    const model = await loadExportModel(report, kase, String(revision));
    if ("error" in model) { await restore(); return { ok: false, status: model.status, error: model.error }; }
    model.status = "final";
    model.fromWorking = false;
    const letterhead = await loadLetterhead(kase.organizationId, "default");
    if (letterhead) model.brand = letterhead.brand;
    const files = await Promise.all(FORMATS.map(async (format) => ({ format, data: await render(format, model, format === "docx" ? letterhead?.docx ?? null : null) })));

    const scope = scopeOf(kase.organizationId);
    const total = BigInt(files.reduce((n, f) => n + f.data.length, 0));
    const quota = await quotaProblem(scope, total);
    if (quota) { await restore(); return { ok: false, status: 507, error: quota }; }

    const last = await prisma.caseReportFinal.findFirst({ where: { reportId: report.id }, orderBy: { version: "desc" }, select: { version: true } });
    const version = (last?.version ?? 0) + 1;
    const folderId = await ensureFolders(kase.id, null, ["Reports", report.title, `Version ${version} (revision ${revision})`], actor.id);

    const items: { id: string; name: string; format: ExportFormat; sha256: string; size: number }[] = [];
    for (const f of files) {
      const chosen = await chooseSource(scope, BigInt(f.data.length));
      if (!chosen.source) throw new Error(chosen.reason);
      const staging = path.join(chosen.source.path, "staging", `report-${crypto.randomUUID()}.partial`);
      await fs.promises.mkdir(path.dirname(staging), { recursive: true });
      await fs.promises.writeFile(staging, f.data, { mode: 0o640 });
      staged.push(staging);
      const hashes = hashesOf(f.data);
      const name = exportFileName({ ...model, title: `${model.title} v${version}` }, f.format);
      const item = await finalizeStoredItem({
        source: chosen.source, staging, sizeBytes: BigInt(f.data.length), hashes,
        caseId: kase.id, organizationId: kase.organizationId, folderId, filename: name,
        addedById: actor.id, actor: custody,
        addedDetails: { via: "report finalised", report: report.title, reportId: report.id, version, revision, format: f.format, letterhead: letterhead?.name ?? null, approvedById: opts.approvedById ?? null },
      });
      items.push({ id: item.id, name: item.name, format: f.format, sha256: hashes.sha256, size: f.data.length });
    }

    const final = await prisma.$transaction(async (tx) => {
      const fin = await tx.caseReportFinal.create({
        data: { reportId: report.id, version, revision, finalizedById: actor.id, approvedById: opts.approvedById ?? null, folderId, note: opts.note?.slice(0, 1000) ?? null },
      });
      for (const it of items) {
        await tx.caseReportExport.create({
          data: { reportId: report.id, revision, fromWorking: false, format: it.format, sha256: it.sha256, sizeBytes: it.size, letterheadId: letterhead?.id ?? null, finalId: fin.id, evidenceItemId: it.id, createdById: actor.id },
        });
      }
      await tx.caseReport.update({
        where: { id: report.id },
        data: { status: "final", finalRevision: revision, workingContent: Prisma.DbNull, workingBase: null, workingById: null, workingAt: null },
      });
      return fin;
    });

    // Custody of what the report relies on: each cited evidence item still in the case.
    const citedIds = [...new Set(model.cited.filter((c) => c.kind === "evidence").map((c) => c.id))];
    const cited = citedIds.length ? await prisma.evidenceItem.findMany({ where: { id: { in: citedIds }, caseId: kase.id }, select: { id: true } }) : [];
    for (const c of cited) {
      await logCustody(prisma, {
        itemId: c.id, caseId: kase.id, action: "cited_in_final_report", actor: custody,
        details: { report: report.title, reportId: report.id, version, revision, exports: items.map((i) => ({ name: i.name, sha256: i.sha256 })) },
      });
    }
    await prisma.auditLog.create({
      data: {
        actorId: actor.id, actorEmail: actor.email, actorIp: custody.ip, action: "report_finalised", resourceType: "case_report", resourceId: report.id,
        organizationId: kase.organizationId,
        metadata: { caseId: kase.id, title: report.title, version, revision, finalId: final.id, approvedById: opts.approvedById ?? null, exports: items.map((i) => ({ name: i.name, sha256: i.sha256 })), citedEvidence: cited.length } as never,
      },
    });
    return { ok: true, version, revision, folderId, items: items.map(({ size: _s, ...i }) => i), cited: cited.length };
  } catch (e) {
    await restore();
    for (const f of staged) await fs.promises.unlink(f).catch(() => {});
    console.error("[report-studio] finalise", e);
    return { ok: false, status: 500, error: `Finalising failed: ${(e as Error).message}` };
  }
}
