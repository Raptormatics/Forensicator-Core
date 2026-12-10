/**
 * GET /api/collector/session: what a collector holding an upload token may do. It is how Live
 * Forensicator checks its token when a run starts, and learns the case it uploads into.
 * Only for upload tokens; the answer names the case and nothing else in it.
 */
export const runtime = "nodejs";
export const dynamic = "force-dynamic";

import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { AuthError } from "@/lib/auth/api-guard";
import { isUploadToken, requireUploadAuth } from "@/lib/auth/upload-token";

export async function GET(req: NextRequest) {
  if (!isUploadToken(req)) {
    return NextResponse.json({ error: "This endpoint is for collection upload tokens (fut_...)." }, { status: 400 });
  }
  try {
    const { token } = await requireUploadAuth(req);
    const kase = await prisma.case.findUnique({ where: { id: token!.caseId }, select: { id: true, caseSeq: true, title: true, status: true } });
    return NextResponse.json({
      case: kase,
      expiresAt: token!.expiresAt,
      singleHost: token!.singleHost,
      boundHostname: token!.boundHostname,
      allows: ["investigations/upload", "host-artifacts/uploads"],
    });
  } catch (e) {
    if (e instanceof AuthError) return e.toResponse();
    throw e;
  }
}
