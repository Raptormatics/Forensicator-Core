/** GET /api/reports/studio/[reportId]/sources?kind=evidence|finding|timeline|ioc|analysis&q=
 *  What can be cited from the case, for the editor's Insert panel. */
import { NextRequest, NextResponse } from "next/server";
import { jsonSafe } from "@/lib/evidence/access";
import { loadReport } from "@/lib/report-studio/access";
import { loadCaseData, SOURCE_LABEL } from "@/lib/report-studio/case-data";
import type { CitationAttrs } from "@/lib/report-studio/doc";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Params = { params: Promise<{ reportId: string }> };

export async function GET(req: NextRequest, props: Params) {
  const { reportId } = await props.params;
  const l = await loadReport(req, reportId);
  if (l instanceof NextResponse) return l;
  const kind = req.nextUrl.searchParams.get("kind") ?? "evidence";
  const q = (req.nextUrl.searchParams.get("q") ?? "").toLowerCase();
  const data = await loadCaseData(l.kase.id);
  type Item = CitationAttrs & { sub: string };
  let items: Item[] = [];
  if (kind === "evidence") items = data.evidence.map((e) => ({ kind: "evidence", id: e.id, label: e.name, detail: e.sha256 ? `SHA-256 ${e.sha256}` : null, href: `/cases/${l.kase.id}/evidence`, sub: `${e.folder} · ${e.kind.replace(/_/g, " ")}` }));
  else if (kind === "finding") items = data.findings.filter((f) => f.status !== "false_positive").map((f) => ({ kind: "finding", id: f.id, label: f.title, detail: `${SOURCE_LABEL[f.source]} · ${f.severity}${f.host ? ` · ${f.host}` : ""}`, href: f.href, sub: `${SOURCE_LABEL[f.source]} · ${f.severity} · ${f.category}` }));
  else if (kind === "timeline") items = data.timeline.map((t) => ({ kind: "timeline", id: t.id, label: t.title, detail: `${t.timestamp.toISOString()} · ${t.category}`, href: null, sub: `${t.timestamp.toISOString().replace("T", " ").slice(0, 19)} · ${t.severity}` }));
  else if (kind === "ioc") items = data.iocs.map((i) => ({ kind: "ioc", id: `${i.type}:${i.value}`, label: i.value, detail: `${i.type} · seen in ${i.sources.join(", ")}`, href: null, sub: `${i.type} · ${i.sources.join(", ")}` }));
  else if (kind === "analysis") items = data.analyses.map((a) => ({ kind: "analysis", id: a.id, label: `${a.kind}: ${a.name}`, detail: a.host ? `host ${a.host}` : null, href: a.href, sub: `${a.status} · ${a.findings} findings` }));
  if (q) items = items.filter((i) => `${i.label} ${i.sub}`.toLowerCase().includes(q));
  return NextResponse.json(jsonSafe({ items: items.slice(0, 200), total: items.length }));
}
