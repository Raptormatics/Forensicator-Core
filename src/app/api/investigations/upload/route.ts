import { NextRequest, NextResponse } from "next/server";
import { ZodError } from "zod";
import { prisma } from "@/lib/db/prisma";
import { AuthError } from "@/lib/auth/api-guard";
import { uploadMetadataSchema } from "@/lib/schemas/upload";
import { UploadValidationError } from "@/lib/upload/zip";
import { ingestInvestigationZip, MAX_INVESTIGATION_ZIP_BYTES } from "@/lib/upload/ingest-investigation";
import { queueCollectorStore, stageBuffer } from "@/lib/evidence/collector-store";
import { canAccessOrg } from "@/lib/auth/org-access";
import { assertTokenCase, bindTokenHost, recordTokenUse, requireUploadAuth } from "@/lib/auth/upload-token";

// The parsing and everything it creates is in src/lib/upload/ingest-investigation.ts, shared
// with the Evidence Store's "send to Investigations".

export const runtime = "nodejs";
export const dynamic = "force-dynamic";


export async function POST(request: NextRequest) {
  try {
    const formData = await request.formData();
    const upload = formData.get("file");

    if (!isUploadedFile(upload)) {
      return NextResponse.json(
        { error: "missing_file", message: "Upload a ZIP archive in the form field named file." },
        { status: 400 }
      );
    }

    if (upload.size > MAX_INVESTIGATION_ZIP_BYTES) {
      return NextResponse.json(
        { error: "file_too_large", message: "ZIP uploads are limited to 100 MB for the MVP." },
        { status: 413 }
      );
    }

    // Validate case (mandatory — every upload must belong to a case). A collection upload
    // token (fut_...) may upload only into its own case, for its own host.
    const auth = await requireUploadAuth(request);
    const caller = auth.actor;
    const caseId = stringFormValue(formData.get("caseId"));
    if (!caseId) {
      return NextResponse.json(
        { error: "missing_case", message: "Every upload must be linked to a case. Select or create one before uploading." },
        { status: 400 }
      );
    }
    const kase = await prisma.case.findUnique({ where: { id: caseId }, select: { id: true, status: true, organizationId: true } });
    // Another organization's case is treated as nonexistent.
    if (!kase || !canAccessOrg(caller, kase.organizationId)) {
      return NextResponse.json(
        { error: "invalid_case", message: "The specified case does not exist." },
        { status: 400 }
      );
    }
    if (kase.status === "closed") {
      return NextResponse.json(
        { error: "case_closed", message: "This case is closed and cannot accept new uploads. Reopen it first." },
        { status: 403 }
      );
    }
    assertTokenCase(auth, kase.id);

    const zipBuffer = Buffer.from(await upload.arrayBuffer());
    const ingested = await ingestInvestigationZip({
      buffer: zipBuffer,
      archiveName: upload.name,
      archiveSize: upload.size,
      caseId: kase.id,
      organizationId: kase.organizationId,
      actor: caller,
      hostname: stringFormValue(formData.get("hostname")),
      title: stringFormValue(formData.get("title")),
      description: stringFormValue(formData.get("description")),
      formMetadata: parseFormMetadata(formData.get("metadata")),
      beforeCreate: (hostname) => bindTokenHost(auth, hostname),
    });

    await recordTokenUse(auth, request, "investigation", { investigationId: ingested.investigationId, hostname: ingested.hostname, archiveSha256: ingested.archiveSha256 });

    // A collector upload (token) is also kept in the case's Evidence Store.
    let evidenceStore: Awaited<ReturnType<typeof queueCollectorStore>> | undefined;
    if (auth.token) {
      const staged = await stageBuffer(kase.organizationId, zipBuffer).catch(() => null);
      evidenceStore = staged
        ? await queueCollectorStore(request, auth, kase, ingested.hostname, [{ rel: upload.name.replace(/[\/\\]/g, "_") || "investigation.zip", path: staged, move: true }], BigInt(zipBuffer.length), "the investigation archive")
        : { queued: false, reason: "No Evidence Store storage source has room for the archive." };
    }

    return NextResponse.json(
      evidenceStore ? { ...ingested.response, evidence_store: evidenceStore } : ingested.response,
      { status: 201 }
    );
  } catch (error) {
    if (error instanceof UploadValidationError) {
      return NextResponse.json(
        { error: "invalid_upload", message: error.message, issues: error.issues },
        { status: 400 }
      );
    }

    if (error instanceof SyntaxError) {
      return NextResponse.json({ error: "invalid_json", message: error.message }, { status: 400 });
    }

    // Auth failures (requireUploadAuth, and an upload token used outside its case or host)
    if (error instanceof AuthError) {
      return error.toResponse();
    }

    if (error instanceof ZodError) {
      return NextResponse.json(
        { error: "invalid_upload", message: "Upload metadata failed validation.", issues: error.flatten() },
        { status: 400 }
      );
    }

    const detail = error instanceof Error
      ? { message: error.message, name: error.name }
      : { message: String(error) };
    console.error("[upload] Upload failed:", error);
    return NextResponse.json(
      {
        error: "upload_failed",
        message: detail.message,
        detail,
      },
      { status: 500 }
    );
  }
}

function parseFormMetadata(value: FormDataEntryValue | null) {
  if (typeof value !== "string" || !value.trim()) {
    return {};
  }

  return uploadMetadataSchema.parse(JSON.parse(value));
}

function stringFormValue(value: FormDataEntryValue | null) {
  return typeof value === "string" && value.trim() ? value.trim() : undefined;
}

function isUploadedFile(value: FormDataEntryValue | null): value is File {
  return (
    typeof value === "object" &&
    value !== null &&
    "arrayBuffer" in value &&
    "name" in value &&
    "size" in value
  );
}

