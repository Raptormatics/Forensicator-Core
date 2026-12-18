/**
 * Host artifacts for the AI Analyst: one search over every parsed artifact of a case's Windows,
 * Linux and macOS collections (execution, persistence, files, browser, commands, accounts…).
 *
 * Each artifact table is read through a SELECT with the same columns, so they can be filtered,
 * counted and ranked together. A collection holds tens of thousands of entries and the model can
 * read a few dozen: repeated ones are folded into a pattern with its count, and within a category
 * the entries the parsers flagged, then those that look suspicious, come first.
 *
 * Kinds come from the parsers (artifact_record_entries.kind); categoryOf sorts ones added later by
 * their names, and what it doesn't recognise is "system", never dropped.
 */
import { Prisma } from "@prisma/client";
import { prisma } from "@/lib/db/prisma";

export const HOST_CATEGORIES = ["persistence", "execution", "files", "web", "commands", "accounts", "network", "detections", "devices", "system"] as const;
export type HostCategory = (typeof HOST_CATEGORIES)[number];

type Source = { table: string; kind: Prisma.Sql; ts: Prisma.Sql; /** What the time means. */ when: Prisma.Sql; text: Prisma.Sql; user?: Prisma.Sql; flags?: Prisma.Sql; /** Points that raise an entry above others of its kind. */ boost?: Prisma.Sql };
const q = Prisma.sql;

const SOURCES: Source[] = [
  { table: "autorun_entries", kind: q`'autoruns'`, ts: q`NULL::timestamp`, when: q`''`, text: q`concat(category, ' | ', key_path, coalesce(' \\ ' || value_name, ''), ' = ', value_data)`,
    // A few Run keys among thousands of services; then services that don't run from System32.
    boost: q`CASE WHEN category <> 'service' THEN 3 WHEN value_data ILIKE '%system32%' OR value_data ILIKE '%syswow64%' THEN 0 ELSE 1 END` },
  { table: "prefetch_entries", kind: q`'prefetch'`, ts: q`(SELECT max(r) FROM unnest(last_run_times) r)`, when: q`'last run'`, text: q`concat(executable_name, ' | runs ', run_count, ' | earliest run kept ', to_char(first_run_time, 'YYYY-MM-DD HH24:MI:SS'))` },
  { table: "amcache_entries", kind: q`'amcache'`, ts: q`first_seen`, when: q`'first seen'`, text: q`concat_ws(' | ', path, 'sha1 ' || sha1, publisher)` },
  { table: "shimcache_entries", kind: q`'shimcache'`, ts: q`last_modified`, when: q`'file modified (not run)'`, text: q`concat(path, CASE execution_flag WHEN true THEN ' | executed' ELSE '' END)` },
  { table: "bam_entries", kind: q`'bam'`, ts: q`last_executed`, when: q`'last run'`, text: q`path`, user: q`sid` },
  { table: "userassist_entries", kind: q`'userassist'`, ts: q`last_executed`, when: q`'last run'`, text: q`concat(program_path, ' | runs ', run_count)` },
  { table: "srum_entries", kind: q`'srum'`, ts: q`"timestamp"`, when: q`'recorded'`, text: q`concat_ws(' | ', coalesce(provider_label, table_name), app_id, left(details::text, 160))`, user: q`user_sid` },
  { table: "timeline_activity_entries", kind: q`'timeline_activity'`, ts: q`start_time`, when: q`'started'`, text: q`concat_ws(' | ', activity_kind, app_display_name, description, reporting_app)`, user: q`profile_name` },
  { table: "wer_report_entries", kind: q`'wer_crash'`, ts: q`event_time`, when: q`'crashed'`, text: q`concat_ws(' | ', event_type, app_name, 'module ' || fault_module_name, 'exception ' || exception_code)` },
  { table: "bits_job_entries", kind: q`'bits_job'`, ts: q`ctime`, when: q`'created'`, text: q`concat_ws(' | ', name, 'from ' || src_fn, 'to ' || dest_fn, 'runs ' || cmd, state)`, user: q`sid`, boost: q`CASE WHEN coalesce(cmd, '') <> '' THEN 3 ELSE 0 END` },
  { table: "lnk_entries", kind: q`'shortcut'`, ts: q`access_time`, when: q`'target accessed'`, text: q`concat_ws(' | ', target_path, 'args ' || arguments, 'share ' || net_name, 'drive ' || drive_type || coalesce(' ' || volume_label, ''), 'machine ' || machine_id)`, boost: q`CASE WHEN net_name IS NOT NULL OR coalesce(arguments, '') <> '' THEN 1 ELSE 0 END` },
  { table: "jump_list_entries", kind: q`'jump_list'`, ts: q`last_accessed`, when: q`'opened'`, text: q`concat_ws(' | ', target_path, 'args ' || arguments, 'app ' || app_id, 'machine ' || machine_name)` },
  { table: "shellbag_entries", kind: q`'shellbag'`, ts: q`last_modified`, when: q`'folder modified'`, text: q`concat('folder browsed: ', path)` },
  { table: "mft_entries", kind: q`'mft'`, ts: q`creation_time`, when: q`'created'`, text: q`concat(coalesce(path, name), CASE WHEN is_directory THEN ' | folder' ELSE ' | ' || coalesce(file_size::text, '?') || ' bytes' END, CASE WHEN NOT is_allocated THEN ' | DELETED' ELSE '' END, CASE WHEN has_alternate_data_streams THEN ' | has alternate data streams' ELSE '' END)` },
  { table: "usn_jrnl_entries", kind: q`'usn_journal'`, ts: q`"timestamp"`, when: q`'changed'`, text: q`concat(file_name, ' | ', array_to_string(reason, ', '))` },
  { table: "recycle_bin_entries", kind: q`'recycle_bin'`, ts: q`deleted_time`, when: q`'deleted'`, text: q`concat('deleted file: ', original_path, ' | ', file_size_bytes, ' bytes')`, user: q`sid` },
  { table: "search_index_entries", kind: q`'search_index'`, ts: q`NULL::timestamp`, when: q`''`, text: q`left(details::text, 300)` },
  { table: "notification_entries", kind: q`'notification'`, ts: q`arrival_time`, when: q`'arrived'`, text: q`concat_ws(' | ', coalesce(handler_label, handler_id), left(regexp_replace(payload, '<[^>]+>', ' ', 'g'), 240))`, user: q`profile_name` },
  { table: "defender_quarantine_entries", kind: q`'defender_quarantine'`, ts: q`"timestamp"`, when: q`'quarantined'`, text: q`concat_ws(' | ', detection_name, left(resources::text, 260))`, boost: q`4` },
  { table: "registry_plugin_entries", kind: q`'registry_' || plugin`, ts: q`"timestamp"`, when: q`'key written'`, text: q`concat_ws(' | ', left(summary, 300), key_path)` },
  { table: "artifact_record_entries", kind: q`kind`, ts: q`"timestamp"`, when: q`CASE WHEN details->>'local_time' = 'true' THEN 'time (host local time, not UTC)' ELSE 'time' END`,
    text: q`concat(left(title, 400), CASE WHEN url IS NOT NULL AND position(url in title) = 0 THEN ' | url ' || left(url, 220) END, CASE WHEN path IS NOT NULL AND position(path in title) = 0 THEN ' | path ' || left(path, 200) END, CASE WHEN ip IS NOT NULL AND position(ip in title) = 0 THEN ' | ip ' || ip END, coalesce(' | from page ' || left(details->>'tab_url', 200), ''), coalesce(' | sha256 ' || sha256, ''))`,
    user: q`user_name`, flags: q`nullif(CASE WHEN jsonb_typeof(details->'findings') = 'string' THEN details->>'findings' END, '')`,
    // Raw command output and sync logs: searchable, but not worth a row before a cron job or a download.
    boost: q`CASE WHEN kind LIKE '%\\_cmd\\_%' OR kind IN ('linux_bpf_program', 'cloud_sync_event', 'logfile_filename') THEN -3 ELSE 0 END` },
];

/** Kinds that only say an image was extracted: nothing in them for a model to read. */
const NO_TEXT = /^(iconcache|thumbcache)_image$|^rdp_cache_collage$/;

const RULES: [RegExp, HostCategory][] = [
  [/^defender_process_scan$/, "execution"],
  [/defender|quarantine$|xprotect|hash_seen|_tcc|security_setting|auth_mechanism|firewall_(off|log)|code_signature/, "detections"],
  [/autorun|scheduled_task|cron|systemd|launch_item|background_item|^wmi_|bits_job|authorized_key|timers|cmd_services|image_file_execution|print_demon|_kext|bpf_program|lsmod|cmd_modules|kernel_taint|system_extensions|plist_entry/, "persistence"],
  [/history$|transcript|notepad/, "commands"],
  [/^browser_|^webcache_(visit|download|app_transfer)|mac_quarantine_event|cloud_sync_event|download/, "web"],
  [/usb|mounted_devices|setupapi|device/, "devices"],
  [/socket|cmd_(tcp|udp|routes|neighbours|interfaces|listening)|known_host|hosts_entry|wlan|firewall_connection|networklist|terminal_services|rdp_|proxy|ras_tracing|openssh_config|ual_dns|nic|network/, "network"],
  [/login|logon|account|shadow|group|sudoers|auth_event|samparse|profilelist|lsa_secret|cmd_who|ual_|public_key/, "accounts"],
  [/prefetch|amcache|shimcache|^bam$|userassist|srum|timeline_activity|wer_crash|^pca_|sccm_execution|_process$|app_usage|recovered_executable|muicache|app_paths/, "execution"],
  [/^mft$|usn_journal|shortcut|jump_list|shellbag|recycle_bin|fs_entry|fsevent|symlink|logfile_|file_access|search_index|immutable/, "files"],
];
export function categoryOf(kind: string): HostCategory {
  return RULES.find(([r]) => r.test(kind))?.[1] ?? "system";
}

/** Text that makes an entry worth reading first: places malware runs from, and tools attackers use. */
const SUSPECT = String.raw`\\(temp|tmp|public|programdata|downloads|perflogs|\$recycle\.bin)\\|(^|[^a-z])/(private/)?(tmp|var/tmp|dev/shm|users/shared)/|appdata\\(local\\temp|roaming\\[^\\]+\.(exe|dll|js|vbs|ps1|bat))|\.(ps1|vbs|hta|bat|scr|iso)($|[^a-z])|encodedcommand|-enc |frombase64|downloadstring|invoke-expression|(^|[^a-z])iex[ (]|certutil[^|]*-(urlcache|decode)|bitsadmin|mimikatz|lsass[^|]*\.dmp|procdump|comsvcs|psexec|ntdsutil|vssadmin|rclone|ngrok|anydesk|teamviewer|netcat|[^a-z]nc -|/dev/tcp/|curl [^|]*\| *(ba)?sh|wget |base64 -d|chmod \+x|nopasswd|https?://[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+`;

/** The most entries of one kind that are ranked. */
export const CAP = 20_000;

const files = (uploadIds: string[]) => q`file_id IN (SELECT id FROM windows_artifact_files WHERE upload_id = ANY(${uploadIds}::uuid[]))`;
const table = (t: string) => Prisma.raw(`"${t}"`);

export async function hostKinds(uploadIds: string[]): Promise<{ kind: string; category: HostCategory; n: number }[]> {
  if (!uploadIds.length) return [];
  const rows = await prisma.$queryRaw<{ kind: string; n: number }[]>`${Prisma.join(SOURCES.map((s) => q`SELECT ${s.kind} AS kind, count(*)::int AS n FROM ${table(s.table)} WHERE ${files(uploadIds)} GROUP BY 1`), " UNION ALL ")}`;
  return rows.filter((r) => r.n > 0 && !NO_TEXT.test(r.kind)).map((r) => ({ ...r, category: categoryOf(r.kind) }));
}

/** "persistence 5,983 (autoruns 5,950, scheduled_task_action 33); …", most useful categories first. */
export function kindSummary(kinds: { kind: string; category: HostCategory; n: number }[], perCategory = 5): string {
  return HOST_CATEGORIES.map((c) => {
    const list = kinds.filter((k) => k.category === c).sort((a, b) => b.n - a.n);
    if (!list.length) return "";
    const more = list.length - perCategory;
    return `${c} ${list.reduce((a, k) => a + k.n, 0)} (${list.slice(0, perCategory).map((k) => `${k.kind} ${k.n}`).join(", ")}${more > 0 ? `, ${more} more` : ""})`;
  }).filter(Boolean).join("; ");
}

export type HostRow = { id: string; kind: string; category: HostCategory; upload_id: string; ts: Date | null; when: string; text: string; user: string | null; flags: string | null; n: number; first: Date | null; last: Date | null };

export type HostSearch = { kind?: string; words: string[]; user?: string; from?: Date; to?: Date; limit: number };

/** The entries to show, how many matched, and their counts by kind. */
export async function searchHost(uploadIds: string[], s: HostSearch): Promise<{ rows: HostRow[]; total: number; counts: { kind: string; category: HostCategory; n: number }[]; unknownKind: boolean; /** Kinds too large to rank whole. */ capped: string[] }> {
  const all = await hostKinds(uploadIds);
  const want = (s.kind ?? "").toLowerCase().replace(/[\s-]+/g, "_").replace(/s$/, "");
  const asked = want ? all.filter((k) => k.category.replace(/s$/, "") === want || k.kind.replace(/s$/, "") === want) : [];
  const near = want && !asked.length ? all.filter((k) => k.kind.includes(want)) : [];
  // A real type this case has none of (browser_download, say): the rest of its category instead.
  const sameCategory = want && !asked.length && !near.length && categoryOf(want) !== "system" ? all.filter((k) => k.category === categoryOf(want)) : [];
  const kinds = asked.length ? asked : near.length ? near : sameCategory.length ? sameCategory : all;
  const unknownKind = !!want && !asked.length && !near.length;
  if (!kinds.length) return { rows: [], total: 0, counts: [], unknownKind, capped: [] };

  const names = kinds.map((k) => k.kind);
  const catSql = q`CASE kind ${Prisma.join(kinds.map((k) => q`WHEN ${k.kind} THEN ${k.category}`), " ")} END`;
  const like = (v: string) => `%${v.replace(/[\\%_]/g, "\\$&")}%`;
  // Only the tables that hold a wanted kind.
  const used = SOURCES.filter((src) => {
    if (src.table === "artifact_record_entries") return kinds.some((k) => !FIXED.has(k.kind) && !k.kind.startsWith("registry_"));
    if (src.table === "registry_plugin_entries") return kinds.some((k) => k.kind.startsWith("registry_"));
    return names.includes(fixedKind(src));
  });
  const cond: Prisma.Sql[] = [q`kind = ANY(${names}::text[])`];
  for (const w of s.words) cond.push(q`text ILIKE ${like(w)}`);
  if (s.user) cond.push(q`(usr ILIKE ${like(s.user)} OR text ILIKE ${like(s.user)})`);
  if (s.from) cond.push(q`ts >= ${s.from}`);
  if (s.to) cond.push(q`ts <= ${s.to}`);
  const selects = used.map((src) => q`
    SELECT id::text AS id, file_id, ${src.kind} AS kind, ${src.ts} AS ts, ${src.when} AS "when", ${src.text} AS text, ${src.user ?? q`NULL::text`} AS usr, ${src.flags ?? q`NULL::text`} AS flags, ${src.boost ?? q`0`} AS boost
    FROM ${table(src.table)} WHERE ${files(uploadIds)}`);
  const entries = Prisma.join(selects, " UNION ALL ");
  const where = Prisma.join(cond, " AND ");

  const filtered = s.words.length || s.user || s.from || s.to;
  const counts = filtered
    ? (await prisma.$queryRaw<{ kind: string; n: number }[]>`SELECT kind, count(*)::int AS n FROM (${entries}) x WHERE ${where} GROUP BY 1`).map((r) => ({ ...r, category: categoryOf(r.kind) }))
    : kinds;
  const total = counts.reduce((x, k) => x + k.n, 0);
  if (!total) return { rows: [], total, counts, unknownKind, capped: [] };

  type Raw = Omit<HostRow, "category" | "user"> & { usr: string | null; cat: HostCategory };
  // Ranking reads the text of each entry: of a kind with more than CAP (a whole MFT, say), only the
  // flagged and then the newest ones are ranked, and the model is told.
  const rows = await prisma.$queryRaw<Raw[]>`
    WITH e AS (${Prisma.join(selects.map((sel) => q`(SELECT * FROM (SELECT x.*, row_number() OVER (PARTITION BY kind ORDER BY (flags IS NOT NULL) DESC, boost DESC, ts DESC NULLS LAST) AS pos FROM (${sel}) x WHERE ${where}) y WHERE pos <= ${CAP})`), " UNION ALL ")}),
    c AS (SELECT e.*, (CASE WHEN flags IS NOT NULL THEN 4 ELSE 0 END) + (CASE WHEN text ~* ${SUSPECT} THEN 2 ELSE 0 END) + boost AS score,
                 left(regexp_replace(text, '[0-9a-f]{8,}|[0-9]+', '#', 'gi'), 220) AS pattern FROM e),
    p AS (SELECT DISTINCT ON (kind, pattern) *, (count(*) OVER w)::int AS n, min(ts) OVER w AS first, max(ts) OVER w AS last
          FROM c WINDOW w AS (PARTITION BY kind, pattern) ORDER BY kind, pattern, score DESC, ts DESC NULLS LAST),
    k AS (SELECT *, ${catSql} AS cat, row_number() OVER (PARTITION BY kind ORDER BY score DESC, ts DESC NULLS LAST) AS in_kind FROM p),
    -- Within a category, the kinds take turns; across categories, so do the categories.
    r AS (SELECT *, row_number() OVER (PARTITION BY cat ORDER BY score DESC, in_kind, ts DESC NULLS LAST) AS in_cat FROM k)
    SELECT r.id, r.kind, r.cat, f.upload_id::text AS upload_id, r.ts, r."when", r.text, r.usr, r.flags, r.n, r.first, r.last
    FROM r JOIN windows_artifact_files f ON f.id = r.file_id
    ORDER BY (r.cat = 'system'), r.in_cat, r.score DESC LIMIT ${s.limit}`;
  const order = (c: HostCategory) => HOST_CATEGORIES.indexOf(c);
  return {
    total, counts, unknownKind, capped: counts.filter((k) => k.n > CAP).map((k) => k.kind),
    rows: rows.map(({ usr, cat, ...r }) => ({ ...r, user: usr, category: cat })).sort((a, b) => order(a.category) - order(b.category) || a.kind.localeCompare(b.kind) || (a.ts?.getTime() ?? 0) - (b.ts?.getTime() ?? 0)),
  };
}

/** The kind of a table that holds only one, from its SQL literal. */
function fixedKind(src: Source): string { return /^'([a-z_]+)'$/.exec(src.kind.sql)?.[1] ?? ""; }
const FIXED = new Set(SOURCES.map(fixedKind).filter(Boolean));
