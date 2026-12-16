/** Old address of the disk explorer: it now lives under Disk Analysis. Keeps the volume,
 *  folder and deleted-files view so existing links and bookmarks land in the same place. */
import { redirect } from "next/navigation";

export default async function OldDiskExplorer({ params, searchParams }: {
  params: Promise<{ id: string; itemId: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { itemId } = await params;
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(await searchParams)) for (const x of [v].flat()) if (x !== undefined) q.append(k, x);
  const qs = q.toString();
  redirect(`/disk-analysis/${encodeURIComponent(itemId)}/explore${qs ? `?${qs}` : ""}`);
}
