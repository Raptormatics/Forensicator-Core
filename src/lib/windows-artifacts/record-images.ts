/**
 * Where the image-writing parsers (win-host-parse.py's rdp_cache and
 * thumbcache_db roles) put their output: one folder per WindowsArtifactFile,
 * holding the files each record names in details.image. Written by the
 * processor, served by /api/host-artifacts/records/[id]/image, removed with
 * the upload.
 */
import path from "path";
import { getWinArtifactsDir } from "@/lib/settings/system";

export async function recordImageDir(fileId: string): Promise<string> {
  return path.join(await getWinArtifactsDir(), "record-images", fileId);
}
