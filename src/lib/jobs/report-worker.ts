/**
 * Case data export worker ("forensicator:reports" queue): CSV, JSON and ZIP exports of a
 * case's data. The executive and technical PDFs it used to generate are now Report Studio
 * templates (src/lib/report-studio/templates.ts).
 *
 * Generates CSV/JSON/ZIP files and saves them under the configured
 * reports directory — see src/lib/settings/system.ts's getReportsDir()
 * (Settings -> General override, else REPORTS_DIR env var, else
 * ./reports-output in the project root). Read fresh per job, not cached
 * at module load, so changing it in Settings takes effect immediately —
 * unlike Redis connection info, this isn't tied to any connection pool.
 */
import path from "path";
import fs from "fs";
import { Worker, Job } from "bullmq";
import { getRedisConnection } from "./redis";
import { prisma } from "@/lib/db/prisma";
import type { ReportJobData } from "./queues";
import { getReportsDir } from "@/lib/settings/system";
import { generateEvidenceCsv } from "@/lib/reports/csv-export";
import { generateCaseJson } from "@/lib/reports/json-export";
import { generateCaseZip } from "@/lib/reports/zip-export";

const REPORT_QUEUE = "forensicator-reports";

async function processReport(job: Job<ReportJobData>) {
  const { reportId, caseId, type, format } = job.data;

  await prisma.report.update({ where: { id: reportId }, data: { status: "generating" } });

  const REPORTS_DIR = await getReportsDir();
  fs.mkdirSync(REPORTS_DIR, { recursive: true });

  try {
    let fileBuffer: Buffer;
    let ext: string;

    if (format === "pdf") {
      // Retired: written reports (and their PDFs) are made in the Report Studio
      // (src/lib/report-studio/). A PDF job queued before the update fails with this.
      throw new Error("PDF reports are now written in the Report Studio (the case's Reports page).");
    } else if (format === "csv") {
      const caseInvs = await prisma.investigation.findMany({ where: { caseId }, select: { id: true } });
      const investigationIds = caseInvs.map((ci) => ci.id);
      const rows = investigationIds.length > 0
        ? await prisma.evidence.findMany({
            where: { investigationId: { in: investigationIds } },
            include: { finding: { select: { findingId: true, findingType: true, category: true, severity: true } } },
            orderBy: { createdAt: "asc" },
          })
        : [];
      fileBuffer = Buffer.from(generateEvidenceCsv(rows), "utf8");
      ext = "csv";

    } else if (format === "json") {
      const jsonStr = await generateCaseJson(caseId);
      fileBuffer = Buffer.from(jsonStr, "utf8");
      ext = "json";

    } else {
      fileBuffer = await generateCaseZip(caseId);
      ext = "zip";
    }

    const fileName  = `${reportId}.${ext}`;
    const filePath  = path.join(REPORTS_DIR, fileName);
    fs.writeFileSync(filePath, fileBuffer);

    await prisma.report.update({
      where: { id: reportId },
      data: {
        status:       "ready",
        filePath:     filePath,
        fileSize:     fileBuffer.length,
        // Clear any error left over from an earlier failed attempt on this
        // same job (BullMQ retries in place) — otherwise a report that
        // succeeded on retry still displays its first attempt's error.
        errorMessage: null,
      },
    });

    console.log(`[report-worker] report ${reportId} ready — ${fileBuffer.length} bytes`);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    console.error(`[report-worker] report ${reportId} failed:`, msg);
    await prisma.report.update({
      where: { id: reportId },
      data: { status: "failed", errorMessage: msg },
    });
    throw err; // BullMQ will retry based on job options
  }
}

export function startReportWorker() {
  const worker = new Worker<ReportJobData>(REPORT_QUEUE, processReport, {
    connection: getRedisConnection(),
    concurrency: 2,
  });
  worker.on("error", (err) => console.error("[report-worker]", err));
  return worker;
}
