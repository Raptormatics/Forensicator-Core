import { NextRequest, NextResponse } from "next/server";
import { prisma }            from "@/lib/db/prisma";
import { requireAuth, orgWhere } from "@/lib/auth/api-guard";
import { createLogUpload } from "@/lib/log-analysis/create-upload";
import { notArchived } from "@/lib/cases/archive";
import { canAccessOrg } from "@/lib/auth/org-access";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
// Size limits and EVTX conversion: src/lib/log-analysis/create-upload.ts.

// ── GET /api/log-analysis/uploads ──────────────────────────────────────────
export async function GET(req: NextRequest) {
  try {
    const actor = await requireAuth(req);
    const where = orgWhere(actor);

    // Archived uploads (or ones in an archived case) are on the Archive page.
    const uploads = await prisma.logUpload.findMany({
      where: { ...where, ...notArchived() },
      orderBy: { createdAt: "desc" },
      take: 100,
      select: {
        id: true, filename: true, sourceType: true, status: true,
        eventCount: true, findingCount: true, hostname: true, assetName: true,
        ipAddress: true, errorMessage: true, createdAt: true, updatedAt: true,
        uploadedBy: { select: { email: true, name: true } },
        organization: { select: { id: true, name: true } },
        case: { select: { id: true, title: true, caseSeq: true, status: true, archivedAt: true } },
        _count: { select: { findings: true, iocs: true } },
      },
    });

    return NextResponse.json({ uploads });
  } catch (err: unknown) {
    if (err && typeof err === "object" && "toResponse" in err) return (err as { toResponse(): Response }).toResponse();
    return NextResponse.json({ error: "server_error" }, { status: 500 });
  }
}

// ── POST /api/log-analysis/uploads ─────────────────────────────────────────
export async function POST(req: NextRequest) {
  try {
    const actor = await requireAuth(req);

    const formData   = await req.formData();
    const file       = formData.get("file");
    const sourceType = String(formData.get("sourceType") ?? "").trim();
    const hostname   = String(formData.get("hostname") ?? "").trim() || null;
    const assetName  = String(formData.get("assetName") ?? "").trim() || null;
    const ipAddress  = String(formData.get("ipAddress") ?? "").trim() || null;
    const notes      = String(formData.get("notes") ?? "").trim() || null;
    const caseId     = String(formData.get("caseId") ?? "").trim() || null;

    if (!file || typeof file === "string" || !("arrayBuffer" in file)) {
      return NextResponse.json({ error: "missing_file", message: "Provide a file in the 'file' field." }, { status: 400 });
    }
    if (!sourceType) {
      return NextResponse.json({ error: "missing_source_type", message: "Provide a sourceType." }, { status: 400 });
    }
    if (!caseId) {
      return NextResponse.json({ error: "missing_case", message: "Every log upload must be linked to a case. Select or create one before uploading." }, { status: 400 });
    }
    const kase = await prisma.case.findUnique({ where: { id: caseId }, select: { id: true, status: true, organizationId: true } });
    // Another organization's case is treated as nonexistent.
    if (!kase || !canAccessOrg(actor, kase.organizationId)) {
      return NextResponse.json({ error: "invalid_case", message: "The specified case does not exist." }, { status: 400 });
    }
    if (kase.status === "closed") {
      return NextResponse.json({ error: "case_closed", message: "This case is closed and cannot accept new uploads. Reopen it first." }, { status: 403 });
    }

    const result = await createLogUpload({
      filename: file.name, size: file.size, read: async () => Buffer.from(await file.arrayBuffer()),
      sourceType, hostname, assetName, ipAddress, notes, uploadedById: actor.id, kase,
    });
    if (!result.ok) return NextResponse.json({ error: result.error, message: result.message }, { status: result.status });
    const updated = result.upload;
    return NextResponse.json({ upload: updated }, { status: 201 });
  } catch (err: unknown) {
    if (err && typeof err === "object" && "toResponse" in err) return (err as { toResponse(): Response }).toResponse();
    console.error("[log-analysis/upload] error:", err);
    return NextResponse.json({ error: "server_error", message: String(err) }, { status: 500 });
  }
}
