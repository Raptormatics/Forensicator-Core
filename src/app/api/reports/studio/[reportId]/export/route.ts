/** GET /api/reports/studio/[reportId]/export?format=pdf&revision=<n>|working
 *  The report as PDF (Word comes in R2). Default: what the editor has open (the working copy
 *  when current, else the latest revision). Cited evidence items get their hashes, location
 *  and custody summary in the "Evidence cited" appendix. */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { currentContent, loadReport } from "@/lib/report-studio/access";
import { citationsOf, type JNode } from "@/lib/report-studio/doc";
import { reportPdf, type CitedDetail } from "@/lib/report-studio/pdf";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ reportId: string }> };

const fmtBytes = (n: bigint) => { let v = Number(n); const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; } return `${v.toFixed(i ? 1 : 0)} ${u[i]}`; };

export async function GET(req: NextRequest, props: Params) {
  const { reportId } = await props.params;
  const l = await loadReport(req, reportId);
  if (l instanceof NextResponse) return l;
  const sp = req.nextUrl.searchParams;
  if ((sp.get("format") ?? "pdf") !== "pdf") return NextResponse.json({ error: "Only PDF export so far." }, { status: 400 });
  let content: unknown; let revision = l.report.latestRevision;
  const want = sp.get("revision");
  if (want && want !== "working") {
    const rev = await prisma.caseReportRevision.findUnique({ where: { reportId_number: { reportId, number: Number(want) || 0 } } });
    if (!rev) return NextResponse.json({ error: "Revision not found" }, { status: 404 });
    content = rev.content; revision = rev.number;
  } else {
    content = (await currentContent(l.report)).content;
  }
  const doc = content as JNode;
  const cited = citationsOf(doc);
  const evidenceIds = cited.filter((c) => c.kind === "evidence").map((c) => c.id);
  const items = evidenceIds.length ? await prisma.evidenceItem.findMany({ where: { id: { in: evidenceIds } }, include: { location: { select: { name: true } } } }) : [];
  const custody = evidenceIds.length ? await prisma.evidenceCustodyEvent.groupBy({ by: ["itemId"], where: { itemId: { in: evidenceIds } }, _count: true, _min: { at: true } }) : [];
  const detail = new Map<string, CitedDetail>();
  for (const it of items) {
    const c = custody.find((x) => x.itemId === it.id);
    detail.set(`evidence:${it.id}`, {
      title: it.name,
      lines: [
        `${it.kind.replace(/_/g, " ")}, ${fmtBytes(it.sizeBytes)}${it.storage === "linked" ? `, linked from ${it.location?.name ?? "an evidence location"}: ${it.locationPath}` : ", held in the Evidence Store"}`,
        `SHA-256 ${it.sha256 ?? "(not yet hashed)"}`, `SHA-1 ${it.sha1 ?? "—"}   MD5 ${it.md5 ?? "—"}`,
        ...(it.expectedHash ? [`Expected hash ${it.expectedHash}: ${it.hashStatus === "verified" ? "matches" : "DOES NOT match"}`] : []),
        `Chain of custody: ${c?._count ?? 0} recorded event(s) since ${c?._min.at ? c._min.at.toISOString().slice(0, 10) : "—"}`,
      ],
    });
  }
  const author = await prisma.user.findUnique({ where: { id: l.report.createdById }, select: { name: true, email: true } });
  const caseLabel = `CASE-${String(l.kase.caseSeq).padStart(4, "0")}`;
  const pdf = await reportPdf({ doc, title: l.report.title, caseLabel, author: author?.name || author?.email || "", status: l.report.status, revision, cited: detail });
  const file = `${caseLabel} ${l.report.title}`.replace(/[^\w .-]+/g, "_").slice(0, 120) + ".pdf";
  return new NextResponse(new Uint8Array(pdf), {
    headers: { "Content-Type": "application/pdf", "Content-Disposition": `attachment; filename="${file}"`, "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
  });
}
