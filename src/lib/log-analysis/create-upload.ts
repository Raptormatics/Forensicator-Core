/**
 * Creating a Log Analysis upload from a file's bytes: size limits, EVTX conversion, the
 * LogUpload row and the (in-request) processing. Shared by POST /api/log-analysis/uploads
 * and the Evidence Store's "Send to Log Analysis" (src/lib/evidence/send.ts), so both
 * follow exactly the same rules.
 */
import { prisma } from "@/lib/db/prisma";
import { processLogUpload } from "./processor";
import { convertEvtx, decodeLogBuffer, isEvtx } from "./content";
import { getWinArtifactsPythonPath } from "@/lib/settings/system";

export const LOG_MAX_BYTES = 50 * 1024 * 1024; // 50 MB of text
// Raw .evtx is binary and far denser than its XML rendering is useful to
// cap on — converted events are capped instead (see convertEvtx()).
export const LOG_MAX_EVTX_BYTES = 256 * 1024 * 1024;

export type LogUploadInput = {
  filename: string;
  size: number;
  /** Called only once the size check has passed. */
  read: () => Promise<Buffer>;
  sourceType: string;
  hostname?: string | null;
  assetName?: string | null;
  ipAddress?: string | null;
  notes?: string | null;
  uploadedById: string;
  kase: { id: string; organizationId: string | null };
};

export type LogUploadResult =
  | { ok: true; upload: NonNullable<Awaited<ReturnType<typeof prisma.logUpload.findUnique>>> }
  | { ok: false; status: number; error: string; message: string };

export async function createLogUpload(input: LogUploadInput): Promise<LogUploadResult> {
  const looksEvtx = input.filename.toLowerCase().endsWith(".evtx");
  if (input.size > (looksEvtx ? LOG_MAX_EVTX_BYTES : LOG_MAX_BYTES)) {
    return { ok: false, status: 413, error: "file_too_large", message: looksEvtx ? "Maximum .evtx file size is 256 MB." : "Maximum log file size is 50 MB." };
  }

  const buffer = await input.read();
  const evtx = isEvtx(buffer, input.filename);
  let content: string;
  let conversionNote: string | null = null;
  if (evtx) {
    const converted = await convertEvtx(await getWinArtifactsPythonPath(), buffer);
    if (converted.status === "not_installed") {
      return { ok: false, status: 422, error: "evtx_unsupported", message: "python-evtx is not installed in the Windows Artifacts venv — see deploy/install-winartifacts-deps.sh." };
    }
    if (converted.status === "error") {
      return { ok: false, status: 422, error: "evtx_conversion_failed", message: `Could not read the .evtx file: ${converted.message}` };
    }
    content = converted.text;
    conversionNote = `Converted from EVTX: ${converted.events} event(s)${converted.failed ? `, ${converted.failed} unreadable record(s) skipped` : ""}${converted.truncated ? " — truncated at the conversion cap" : ""}.`;
  } else {
    content = decodeLogBuffer(buffer);
  }

  // Create the upload record (status: pending)
  const upload = await prisma.logUpload.create({
    data: {
      filename:      input.filename,
      sourceType:    evtx ? "windows-event" : input.sourceType,
      status:        "pending",
      hostname:      input.hostname ?? null,
      assetName:     input.assetName ?? null,
      ipAddress:     input.ipAddress ?? null,
      notes:         conversionNote ? [input.notes, conversionNote].filter(Boolean).join("\n") : (input.notes ?? null),
      uploadedById:  input.uploadedById,
      organizationId: input.kase.organizationId,
      caseId:        input.kase.id,
    },
  });

  // Process synchronously (in-request) — fine for files up to 50 MB
  await processLogUpload(upload.id, content);

  const updated = await prisma.logUpload.findUnique({ where: { id: upload.id } });
  return { ok: true, upload: updated! };
}
