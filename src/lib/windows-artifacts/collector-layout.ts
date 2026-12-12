/**
 * Maps a file's path inside the Live Forensicator collector's
 * `artifacts\WindowsArtifacts\` output folder to the Windows Artifact role
 * Core parses it as — the single source of truth for the "Collector folder"
 * upload mode, shared by the upload page (to show the analyst what will be
 * uploaded before anything is sent) and the upload route (which re-derives
 * everything from the same relative path rather than trusting the client's
 * classification).
 *
 * Pure string logic, no Node imports — this file is bundled into the
 * client-side upload page.
 *
 * Folder layout mirrored from the collector's -WINARTIFACTS section
 * (collector/live-forensicator/Windows/Forensicator.ps1):
 *   Registry\{SYSTEM,SOFTWARE,SECURITY,SAM,DEFAULT,Amcache.hve}[.LOG1|.LOG2]
 *   Registry\<profile>\{NTUSER.DAT,UsrClass.dat}[.LOG1|.LOG2]
 *   Registry\Historical\<Windows.old|RegBack>\<HIVE>[.LOG1|.LOG2]
 *   Registry\RestorePoints\<shadow id>\...\_REGISTRY_{MACHINE,USER}_<name>
 *   Prefetch\*.pf, LNK\<profile>\...\*.lnk
 *   JumpLists\{Automatic,Custom}\<profile>\*
 *   NTFS\{$MFT,$J,UsnJournal_Metadata.txt,$LogFile}, NTFS\Volumes\<tag>\{$MFT,$J}, NTFS\Memory\*
 *   SRUM\SRUDB.dat, Search\{Windows.edb,Windows.db,Windows-gather.db[-wal|-shm]}
 *   Defender\Quarantine\{Entries,ResourceData}\..., Defender\{DetectionHistory,Support}\...
 *   WER\<System|profile>\..., RecycleBin\<SID>\{$I*,$R*}
 *   Notifications\<profile>\{wpndatabase.db,appdb.dat}, BITS\{qmgr0.dat,qmgr1.dat,qmgr.db}
 *   Timeline\<profile>\<cdp id>\ActivitiesCache.db
 *   WMI\PermanentSubscriptions.json, WMI\Repository\...
 *   ApplicationArtifacts\<target>\<profile|System>\...
 *   CollectionManifest\artifact-collection-manifest.json
 * and, from collector v4.5.0:
 *   ScheduledTasks\{Tasks\...,Legacy\*.job}, PCA\*.txt, SetupAPI\setupapi*.log
 *   UAL\*.mdb, Browsers\<profile>\<browser>\<browser profile>\<db>[-wal|-shm]
 *   Browsers\<profile>\WebCache\WebCacheV01.dat, RDPCache\<profile>\*
 *   Thumbcache\<profile>\{thumbcache,iconcache}_*.db, PowerShellTranscripts\...
 *   OpenSSH\{Server,Users\<profile>}\..., Network\{etc,Firewall}\...
 *   WLAN\<interface>\*.xml, SCCM\Logs\*, WSL\{<profile>\<distro>,Custom\<name>}\..., WSL\wsl-distributions.csv
 *
 * plus the collector's other artifacts\<folder> outputs next to
 * WindowsArtifacts: LOG4J\*.txt, GroupPolicy\GPOReport.html and the RAM\
 * HTML/clipboard extras (parsed here as collector_extra), and EVTX\,
 * IISLogs\, TomCatLogs\, PCAP\ and RAM images, which belong to the Log /
 * PCAP / RAM Analysis uploads and are reported as such.
 *
 * Every path handled here is relative to the host's `artifacts` folder:
 * "WindowsArtifacts/Registry/SYSTEM", "LOG4J/log4j.txt", ...
 *
 * The Linux collector's -A mode writes artifacts\LinuxArtifacts\ instead
 * (collector/live-forensicator/Linux/Forensicator-Share/linux_artifacts.sh):
 *   Files/<absolute path>  raw copies mirrored at their real path
 *   Commands/*.txt         command output (sockets, packages, symlinks, ...)
 *   Processes/processes.tsv, Processes/recovered/*.bin
 *   Timeline/bodyfile.txt, Logs/journal.log
 *   CollectionManifest/artifact-collection-manifest.json (same format)
 * Its logs are classified as `log` — the upload page sends those to Log
 * Analysis rather than parsing them here (see classifyLinuxPath).
 *
 * The macOS collector's -A mode writes artifacts/MacArtifacts/
 * (collector/live-forensicator/MacOS/Forensicator-Share/macos_artifacts.sh)
 * in the same shape — Files/, Commands/ (plus codesign.tsv and
 * applications.json), Processes/processes.tsv, Timeline/bodyfile.txt,
 * Logs/unifiedlog-*.log, CollectionManifest/ — with SQLite -wal/-shm files
 * riding along on their database's row (see classifyMacPath).
 */
import type { WinArtifactFileRole } from "./types";

export type CollectorClassification =
  /** A parseable artifact — becomes one WindowsArtifactFile. */
  | {
      kind: "artifact";
      role: WinArtifactFileRole;
      /** Pairs a hive with its .LOG1/.LOG2 sidecars and $J with its
       * fsutil metadata — the sidecar's `attachTo` equals this. */
      groupKey: string;
      profileName: string | null;
      provenance: string | null;
    }
  /** Rides along on another artifact's WindowsArtifactFile row. */
  | { kind: "sidecar"; sidecar: "log1" | "log2" | "usn_metadata"; attachTo: string }
  /** The collector's own CollectionManifest JSON — verified against, not parsed as an artifact. */
  | { kind: "manifest" }
  /** A Linux log — sent to Log Analysis (same case), not a host artifact. */
  | { kind: "log"; label: string; gzip: boolean }
  /** Recognized collector output that Core doesn't parse (yet) — listed, not uploaded. */
  | { kind: "unsupported"; label: string }
  /** Not collector output Core cares about (CSV copy of the manifest, WER attachments, ...). */
  | { kind: "ignored"; reason: string };

/** Roles the collector-folder intake currently uploads. A role recognized by
 * classifyCollectorPath() but absent here is reported as "unsupported". */
export const SUPPORTED_COLLECTOR_ROLES: ReadonlySet<WinArtifactFileRole> = new Set<WinArtifactFileRole>([
  "system_hive", "software_hive", "security_hive", "sam_hive", "default_hive", "ntuser_hive", "amcache_hive", "usrclass_hive",
  "prefetch", "lnk", "jumplist_automatic", "jumplist_custom", "mft", "usnjrnl", "srum_db",
  "wer_report", "wer_dump", "recycle_bin", "notification_db", "search_edb",
  "quarantine_entry", "quarantine_resource", "bits_queue", "timeline_db",
  "search_sqlite", "bits_ese", "wmi_subscriptions", "wbem_repository", "defender_detection_history",
  "defender_support_log", "app_artifact", "logfile", "recycle_payload", "memory_file", "collector_extra",
  "scheduled_task", "pca_log", "setupapi_log", "ual_db", "browser_db", "webcache_db", "rdp_cache", "thumbcache_db",
  "ps_transcript", "openssh_file", "hosts_file", "firewall_log", "wlan_profile", "sccm_log", "wsl_file",
  "linux_accounts", "linux_sudoers", "linux_login_records", "linux_shell_history", "linux_authorized_keys",
  "linux_known_hosts", "linux_cron", "linux_systemd_unit", "linux_config_file", "linux_command_output",
  "linux_processes", "linux_recovered_exe", "linux_bodyfile",
  "mac_accounts", "mac_sudoers", "mac_shell_history", "mac_authorized_keys", "mac_known_hosts", "mac_cron",
  "mac_launch_item", "mac_plist", "mac_config_file", "mac_command_output", "mac_processes", "mac_bodyfile",
  "mac_tcc", "mac_quarantine", "mac_knowledgec", "mac_xprotect", "mac_fsevents",
]);

const ARTIFACT_ROOTS = ["windowsartifacts", "linuxartifacts", "macartifacts"];

const MACHINE_HIVES: Record<string, WinArtifactFileRole> = {
  system: "system_hive",
  software: "software_hive",
  security: "security_hive",
  sam: "sam_hive",
  default: "default_hive",
  "amcache.hve": "amcache_hive",
};

const PROFILE_HIVES: Record<string, WinArtifactFileRole> = {
  "ntuser.dat": "ntuser_hive",
  "usrclass.dat": "usrclass_hive",
};

/** Normalizes a browser webkitRelativePath / zip entry / Windows path to
 * forward-slash segments starting just below `WindowsArtifacts` (or the
 * Linux and macOS collectors' `LinuxArtifacts`/`MacArtifacts`) — the key the CollectionManifest is
 * matched on. Returns null when the path isn't inside either folder. */
export function windowsArtifactsRelativePath(rawPath: string): string | null {
  const parts = rawPath.replace(/\\/g, "/").split("/").filter(Boolean);
  const idx = parts.findIndex((p) => ARTIFACT_ROOTS.includes(p.toLowerCase()));
  if (idx < 0 || idx === parts.length - 1) return null;
  return parts.slice(idx + 1).join("/");
}

/** Path relative to the host's `artifacts` folder — the form every
 * classifier/route function here takes — from whichever folder the analyst
 * picked: the host folder (<host>/artifacts/...), `artifacts` itself, or
 * `WindowsArtifacts` itself. Null when it's none of those. */
export function collectorRelativePath(rawPath: string): string | null {
  const parts = rawPath.replace(/\\/g, "/").split("/").filter(Boolean);
  const lower = parts.map((p) => p.toLowerCase());
  const wa = lower.findIndex((p) => ARTIFACT_ROOTS.includes(p));
  const art = lower.indexOf("artifacts");
  if (art >= 0 && art < parts.length - 2 && (wa < 0 || wa === art + 1)) return parts.slice(art + 1).join("/");
  if (wa >= 0 && wa < parts.length - 1) return parts.slice(wa).join("/");
  return null;
}

/** The host folder name (e.g. "DESKTOP-FAVOUR") when the analyst picked the
 * collector's per-host folder rather than WindowsArtifacts itself —
 * <host>/artifacts/WindowsArtifacts/... */
export function hostnameFromCollectorPath(rawPath: string): string | null {
  const parts = rawPath.replace(/\\/g, "/").split("/").filter(Boolean);
  const idx = parts.findIndex((p) => ARTIFACT_ROOTS.includes(p.toLowerCase()));
  if (idx >= 2 && parts[idx - 1].toLowerCase() === "artifacts") return parts[idx - 2];
  return null;
}

function stripLogSuffix(name: string): { base: string; log: "log1" | "log2" | null } {
  const m = name.match(/^(.*)\.(log1|log2)$/i);
  return m ? { base: m[1], log: m[2].toLowerCase() as "log1" | "log2" } : { base: name, log: null };
}

function hive(role: WinArtifactFileRole, groupKey: string, log: "log1" | "log2" | null, profileName: string | null, provenance: string | null): CollectorClassification {
  return log
    ? { kind: "sidecar", sidecar: log, attachTo: groupKey }
    : { kind: "artifact", role, groupKey, profileName, provenance };
}

/** `relPath` is relative to the host's `artifacts` folder (see collectorRelativePath). */
export function classifyCollectorPath(relPath: string): CollectorClassification {
  const all = relPath.replace(/\\/g, "/").split("/").filter(Boolean);
  if ((all[0] ?? "").toLowerCase() === "linuxartifacts") return classifyLinuxPath(all.slice(1));
  if ((all[0] ?? "").toLowerCase() === "macartifacts") return classifyMacPath(all.slice(1));
  if ((all[0] ?? "").toLowerCase() !== "windowsartifacts") return classifyHostExtra(all);
  const parts = all.slice(1);
  const lower = parts.map((p) => p.toLowerCase());
  const name = parts[parts.length - 1] ?? "";
  const lname = name.toLowerCase();
  const top = lower[0];
  const dirKey = lower.slice(0, -1).join("/");

  switch (top) {
    case "registry": {
      const { base, log } = stripLogSuffix(name);
      const lbase = base.toLowerCase();
      // Registry\Historical\<label>\<HIVE>
      if (lower[1] === "historical" && parts.length === 4) {
        const role = MACHINE_HIVES[lbase];
        if (role) return hive(role, `${dirKey}/${lbase}`, log, null, `historical:${parts[2]}`);
      }
      // Registry\RestorePoints\<shadow id>\...\_REGISTRY_<MACHINE|USER>_<name>
      if (lower[1] === "restorepoints" && parts.length >= 4) {
        const provenance = `restore_point:${parts[2]}`;
        const machine = lbase.match(/^_registry_machine_(system|software|security|sam)$/);
        if (machine) return hive(MACHINE_HIVES[machine[1]], `${dirKey}/${lbase}`, log, null, provenance);
        if (lbase === "_registry_user_.default") return hive("default_hive", `${dirKey}/${lbase}`, log, null, provenance);
        const user = base.match(/^_REGISTRY_USER_(NTUSER|USRCLASS)_(S-1-[0-9-]+)$/i);
        if (user) return hive(user[1].toUpperCase() === "NTUSER" ? "ntuser_hive" : "usrclass_hive", `${dirKey}/${lbase}`, log, user[2], provenance);
        return { kind: "ignored", reason: "unrecognized restore-point file" };
      }
      // Registry\<HIVE>
      if (parts.length === 2 && MACHINE_HIVES[lbase]) {
        return hive(MACHINE_HIVES[lbase], `registry/${lbase}`, log, null, "live");
      }
      // Registry\<profile>\NTUSER.DAT|UsrClass.dat
      if (parts.length === 3 && PROFILE_HIVES[lbase]) {
        return hive(PROFILE_HIVES[lbase], `${dirKey}/${lbase}`, log, parts[1], "live");
      }
      return { kind: "ignored", reason: "unrecognized registry file" };
    }

    case "prefetch":
      return lname.endsWith(".pf")
        ? { kind: "artifact", role: "prefetch", groupKey: relPath, profileName: null, provenance: null }
        : { kind: "ignored", reason: "not a .pf file" };

    case "lnk":
      return lname.endsWith(".lnk")
        ? { kind: "artifact", role: "lnk", groupKey: relPath, profileName: parts[1] ?? null, provenance: null }
        : { kind: "ignored", reason: "not a .lnk file" };

    case "jumplists":
      if (lname.endsWith(".automaticdestinations-ms")) return { kind: "artifact", role: "jumplist_automatic", groupKey: relPath, profileName: parts[2] ?? null, provenance: null };
      if (lname.endsWith(".customdestinations-ms")) return { kind: "artifact", role: "jumplist_custom", groupKey: relPath, profileName: parts[2] ?? null, provenance: null };
      return { kind: "ignored", reason: "not a Jump List file" };

    case "ntfs": {
      // NTFS\Volumes\<tag>\$MFT|$J — one per additional volume.
      const volume = lower[1] === "volumes" && parts.length === 4 ? parts[2] : null;
      const provenance = volume ? `volume:${volume}` : "live";
      if (lower[1] === "memory") return { kind: "artifact", role: "memory_file", groupKey: relPath, profileName: null, provenance: null };
      if (lname === "$mft") return { kind: "artifact", role: "mft", groupKey: `${dirKey}/$mft`, profileName: null, provenance };
      if (lname === "$j") return { kind: "artifact", role: "usnjrnl", groupKey: `${dirKey}/$j`, profileName: null, provenance };
      if (lname === "usnjournal_metadata.txt") return { kind: "sidecar", sidecar: "usn_metadata", attachTo: `${dirKey}/$j` };
      if (lname === "$logfile") return { kind: "artifact", role: "logfile", groupKey: `${dirKey}/$logfile`, profileName: null, provenance };
      return { kind: "ignored", reason: "unrecognized NTFS file" };
    }

    case "srum":
      return lname === "srudb.dat"
        ? { kind: "artifact", role: "srum_db", groupKey: relPath, profileName: null, provenance: null }
        : { kind: "ignored", reason: "SRUM extensions export (Core reads them from the SOFTWARE hive instead)" };

    case "search":
      if (lname === "windows.edb") return { kind: "artifact", role: "search_edb", groupKey: relPath, profileName: null, provenance: null };
      // Windows 11 SQLite format; -wal/-shm ride along on the database's own
      // row (log1/log2 storage slots) so uncheckpointed frames are applied.
      if (lname === "windows.db" || lname === "windows-gather.db") return { kind: "artifact", role: "search_sqlite", groupKey: `search/${lname}`, profileName: null, provenance: null };
      if (lname.endsWith(".db-wal")) return { kind: "sidecar", sidecar: "log1", attachTo: `search/${lname.slice(0, -4)}` };
      if (lname.endsWith(".db-shm")) return { kind: "sidecar", sidecar: "log2", attachTo: `search/${lname.slice(0, -4)}` };
      return { kind: "ignored", reason: "unrecognized Search file" };

    case "defender":
      if (lower[1] === "quarantine" && lower[2] === "entries" && parts.length >= 4) return { kind: "artifact", role: "quarantine_entry", groupKey: relPath, profileName: null, provenance: null };
      if (lower[1] === "quarantine" && lower[2] === "resourcedata" && parts.length >= 4) return { kind: "artifact", role: "quarantine_resource", groupKey: relPath, profileName: null, provenance: null };
      if (lower[1] === "detectionhistory") return { kind: "artifact", role: "defender_detection_history", groupKey: relPath, profileName: null, provenance: null };
      if (lower[1] === "support") {
        return lname.endsWith(".log")
          ? { kind: "artifact", role: "defender_support_log", groupKey: relPath, profileName: null, provenance: null }
          : { kind: "ignored", reason: "Defender WPP/ETW binary trace (not text)" };
      }
      return { kind: "ignored", reason: "unrecognized Defender file" };

    case "wer":
      if (lname.endsWith(".wer")) return { kind: "artifact", role: "wer_report", groupKey: relPath, profileName: parts[1] && lower[1] !== "system" ? parts[1] : null, provenance: null };
      if (lname.endsWith(".dmp") || lname.endsWith(".hdmp")) return { kind: "artifact", role: "wer_dump", groupKey: relPath, profileName: parts[1] && lower[1] !== "system" ? parts[1] : null, provenance: null };
      return { kind: "ignored", reason: "WER attachment (not a Report.wer or dump)" };

    case "recyclebin": {
      const sid = parts.length === 3 ? parts[1] : null;
      if (lname.startsWith("$i")) return { kind: "artifact", role: "recycle_bin", groupKey: relPath, profileName: sid, provenance: null };
      if (lname.startsWith("$r")) return { kind: "artifact", role: "recycle_payload", groupKey: relPath, profileName: sid, provenance: null };
      return { kind: "ignored", reason: "not a $I/$R file" };
    }

    case "notifications":
      return lname === "wpndatabase.db" || lname === "appdb.dat"
        ? { kind: "artifact", role: "notification_db", groupKey: relPath, profileName: parts[1] ?? null, provenance: null }
        : { kind: "ignored", reason: "unrecognized notification file" };

    case "bits":
      if (lname === "qmgr0.dat" || lname === "qmgr1.dat") return { kind: "artifact", role: "bits_queue", groupKey: relPath, profileName: null, provenance: null };
      if (lname === "qmgr.db") return { kind: "artifact", role: "bits_ese", groupKey: relPath, profileName: null, provenance: null };
      return { kind: "ignored", reason: "unrecognized BITS file" };

    case "timeline":
      return lname === "activitiescache.db"
        ? { kind: "artifact", role: "timeline_db", groupKey: relPath, profileName: parts[1] ?? null, provenance: null }
        : { kind: "ignored", reason: "ActivitiesCache.db sidecar" };

    case "wmi":
      if (lname === "permanentsubscriptions.json") return { kind: "artifact", role: "wmi_subscriptions", groupKey: relPath, profileName: null, provenance: null };
      // OBJECTS.DATA holds the instance data; INDEX.BTR/MAPPING*.MAP are
      // page indexes with nothing to carve.
      if (lower[1] === "repository") {
        return lname === "objects.data"
          ? { kind: "artifact", role: "wbem_repository", groupKey: relPath, profileName: null, provenance: null }
          : { kind: "ignored", reason: "WBEM repository index/mapping file" };
      }
      return { kind: "ignored", reason: "unrecognized WMI file" };

    case "applicationartifacts":
      return parts.length >= 4
        ? { kind: "artifact", role: "app_artifact", groupKey: relPath, profileName: parts[2], provenance: null }
        : { kind: "ignored", reason: "application artifact outside a <target>\\<profile> folder" };

    case "collectionmanifest":
      return lname === "artifact-collection-manifest.json"
        ? { kind: "manifest" }
        : { kind: "ignored", reason: "manifest CSV/summary (the JSON manifest is used)" };

    default:
      return classifyV45Path(parts, lower, relPath);
  }
}

// Browser SQLite databases whose -wal/-shm ride along on their row (log1/log2).
const BROWSER_DBS = new Set(["history", "shortcuts", "top sites", "web data", "cookies", "places.sqlite", "cookies.sqlite", "formhistory.sqlite"]);

/** WindowsArtifacts folders added in collector v4.5.0. `parts` starts below WindowsArtifacts. */
function classifyV45Path(parts: string[], lower: string[], relPath: string): CollectorClassification {
  const name = parts[parts.length - 1] ?? "";
  const lname = name.toLowerCase();
  const top = lower[0];
  const artifact = (role: WinArtifactFileRole, profileName: string | null = null, groupKey = relPath): CollectorClassification =>
    ({ kind: "artifact", role, groupKey, profileName, provenance: "live" });
  const profile = parts.length > 2 ? parts[1] : null;

  switch (top) {
    case "scheduledtasks":
      if (lower[1] === "tasks" && parts.length >= 3) return artifact("scheduled_task");
      if (lower[1] === "legacy" && lname.endsWith(".job")) return artifact("scheduled_task");
      return { kind: "ignored", reason: "unrecognized ScheduledTasks file" };
    case "pca":
      return lname.endsWith(".txt") ? artifact("pca_log") : { kind: "ignored", reason: "unrecognized PCA file" };
    case "setupapi":
      return /^setupapi.*\.log$/.test(lname) ? artifact("setupapi_log") : { kind: "ignored", reason: "not a SetupAPI log" };
    case "ual":
      return lname.endsWith(".mdb") ? artifact("ual_db") : { kind: "ignored", reason: "UAL transaction log/checkpoint (the .mdb databases are parsed)" };
    case "browsers": {
      if (lower[2] === "webcache") {
        return lname === "webcachev01.dat"
          ? artifact("webcache_db", profile)
          : { kind: "ignored", reason: "WebCache transaction log/checkpoint (not replayed)" };
      }
      if (parts.length < 4) return { kind: "ignored", reason: "browser file outside <profile>\\<browser>" };
      const dir = relPath.replace(/\/[^/]*$/, "");
      if (lname.endsWith("-wal") && BROWSER_DBS.has(lname.slice(0, -4))) return { kind: "sidecar", sidecar: "log1", attachTo: `${dir}/${lname.slice(0, -4)}` };
      if (lname.endsWith("-shm") && BROWSER_DBS.has(lname.slice(0, -4))) return { kind: "sidecar", sidecar: "log2", attachTo: `${dir}/${lname.slice(0, -4)}` };
      if (lname.endsWith("-journal")) return { kind: "ignored", reason: "SQLite rollback journal (the database itself is consistent)" };
      if (BROWSER_DBS.has(lname)) return artifact("browser_db", profile, `${dir}/${lname}`);
      if (lname === "bookmarks" || /\.(jsonlz4|baklz4)$/.test(lname)) return artifact("browser_db", profile);
      return { kind: "ignored", reason: "unrecognized browser file" };
    }
    case "rdpcache":
      return /\.(bin|bmc)$/.test(lname) ? artifact("rdp_cache", profile) : { kind: "ignored", reason: "not an RDP bitmap cache file" };
    case "thumbcache":
      return /^(thumbcache|iconcache)_(?!idx)[^.]+\.db$/.test(lname)
        ? artifact("thumbcache_db", profile)
        : { kind: "ignored", reason: "thumbcache index or legacy IconCache.db (no images)" };
    case "powershelltranscripts":
      return lname.endsWith(".txt") ? artifact("ps_transcript", lower[1] === "policy" ? null : profile) : { kind: "ignored", reason: "not a transcript" };
    case "openssh":
      return artifact("openssh_file", lower[1] === "users" && parts.length > 3 ? parts[2] : null);
    case "network":
      if (lower[1] === "etc") return artifact("hosts_file");
      if (lower[1] === "firewall") return artifact("firewall_log");
      return { kind: "ignored", reason: "unrecognized Network file" };
    case "wlan":
      return lname.endsWith(".xml") ? artifact("wlan_profile") : { kind: "ignored", reason: "not a WLAN profile" };
    case "sccm":
      return /\.(log|lo_)$/.test(lname) ? artifact("sccm_log") : { kind: "ignored", reason: "not a ConfigMgr client log" };
    case "wsl":
      if (lname === "wsl-distributions.csv" || lname === ".wslconfig" || lower.includes("rootfs")) return artifact("wsl_file", lower[1] === "custom" ? null : profile);
      return { kind: "ignored", reason: "unrecognized WSL file" };
    default:
      return { kind: "ignored", reason: "not a recognized collector artifact folder" };
  }
}

const HISTORY_FILES = new Set([
  ".bash_history", ".zsh_history", ".sh_history", ".ksh_history", ".history", "fish_history",
  ".python_history", ".mysql_history", ".psql_history", ".sqlite_history", ".node_repl_history",
  ".rediscli_history", ".lesshst", ".viminfo", ".wget-hsts",
]);
const SYSTEMD_UNIT = /\.(service|timer|socket|path|mount|automount|target|conf)$/;

/** Which Log Analysis decoder family a Linux log belongs to — a label for
 * the upload (decoders are still matched line by line). */
function linuxLogLabel(abs: string): string {
  const name = abs.split("/").pop() ?? "";
  if (/^(auth\.log|secure)/.test(name)) return "linux-auth";
  if (abs.includes("/audit/")) return "auditd";
  if (/\/(nginx|apache2|httpd)\//.test(abs)) return /error/.test(name) ? "web-error" : "web-access";
  if (/^(dpkg\.log|history\.log|yum\.log|dnf)/.test(name)) return "package-manager";
  return "syslog";
}

/** Paths below the Linux collector's LinuxArtifacts folder. */
function classifyLinuxPath(parts: string[]): CollectorClassification {
  const relPath = ["LinuxArtifacts", ...parts].join("/");
  const top = (parts[0] ?? "").toLowerCase();
  const name = parts[parts.length - 1] ?? "";
  const artifact = (role: WinArtifactFileRole, profileName: string | null = null): CollectorClassification =>
    ({ kind: "artifact", role, groupKey: relPath, profileName, provenance: "live" });

  switch (top) {
    case "collectionmanifest":
      return name.toLowerCase() === "artifact-collection-manifest.json" ? { kind: "manifest" } : { kind: "ignored", reason: "manifest companion file" };
    case "commands":
      return name.endsWith(".txt") ? artifact("linux_command_output") : { kind: "ignored", reason: "not a command output file" };
    case "processes":
      if (name === "processes.tsv") return artifact("linux_processes");
      if ((parts[1] ?? "").toLowerCase() === "recovered") return artifact("linux_recovered_exe");
      return { kind: "ignored", reason: "unrecognized Processes file" };
    case "timeline":
      return name === "bodyfile.txt" ? artifact("linux_bodyfile") : { kind: "ignored", reason: "unrecognized Timeline file" };
    case "logs":
      return { kind: "log", label: name === "journal.log" ? "systemd-journal" : "syslog", gzip: name.endsWith(".gz") };
    case "files":
      break;
    default:
      return { kind: "ignored", reason: "not a recognized Linux collector folder" };
  }

  // Files/<absolute path>
  const abs = "/" + parts.slice(1).join("/");
  const home = abs.match(/^\/home\/([^/]+)\//);
  const user = home ? home[1] : abs.startsWith("/root/") ? "root" : null;

  if (/^\/etc\/(passwd|group|shadow|gshadow)$/.test(abs)) return artifact("linux_accounts");
  if (abs === "/etc/sudoers" || abs.startsWith("/etc/sudoers.d/")) return artifact("linux_sudoers");
  if (/^\/(var\/log\/(wtmp|btmp)(\.[0-9]+)?|(var\/)?run\/utmp)$/.test(abs)) return artifact("linux_login_records");
  if (/^\/var\/log\/lastlog$|\/(wtmpdb\/wtmp|lastlog\/lastlog2)\.db$/.test(abs)) return { kind: "unsupported", label: "lastlog / wtmpdb database (not parsed yet)" };
  if (abs.startsWith("/var/log/")) return { kind: "log", label: linuxLogLabel(abs), gzip: name.endsWith(".gz") };
  if (abs.startsWith("/boot/System.map")) return { kind: "unsupported", label: "Kernel symbol map — keep with the memory image for RAM Analysis" };
  if (abs.startsWith("/proc/")) return artifact("linux_command_output");
  if (HISTORY_FILES.has(name)) return artifact("linux_shell_history", user);
  if (/\/\.ssh\/authorized_keys2?$/.test(abs)) return artifact("linux_authorized_keys", user);
  if (/\/\.ssh\/known_hosts$/.test(abs)) return artifact("linux_known_hosts", user);
  if (/^\/etc\/(crontab|anacrontab)$|^\/etc\/cron\.[a-z]+\/|^\/var\/spool\/(cron|at|anacron)\//.test(abs)) return artifact("linux_cron", user);
  if ((/\/systemd\//.test(abs) && SYSTEMD_UNIT.test(name)) || /\/systemd\/[a-z-]*generators\//.test(abs)) return artifact("linux_systemd_unit", user);
  return artifact("linux_config_file", user);
}

// SQLite databases whose -wal/-shm companions ride along on their row.
const MAC_DATABASES: Record<string, WinArtifactFileRole> = {
  "tcc.db": "mac_tcc",
  "com.apple.launchservices.quarantineeventsv2": "mac_quarantine",
  "knowledgec.db": "mac_knowledgec",
  "xpdb": "mac_xprotect",
};

function macLogLabel(abs: string): string {
  const name = abs.split("/").pop() ?? "";
  if (/^install\.log/.test(name)) return "macos-install";
  if (/\/(nginx|apache2|httpd)\//.test(abs)) return /error/.test(name) ? "web-error" : "web-access";
  return "syslog";
}

/** Paths below the macOS collector's MacArtifacts folder. */
function classifyMacPath(parts: string[]): CollectorClassification {
  const relPath = ["MacArtifacts", ...parts].join("/");
  const top = (parts[0] ?? "").toLowerCase();
  const name = parts[parts.length - 1] ?? "";
  const lname = name.toLowerCase();
  const artifact = (role: WinArtifactFileRole, profileName: string | null = null, groupKey = relPath): CollectorClassification =>
    ({ kind: "artifact", role, groupKey, profileName, provenance: "live" });

  switch (top) {
    case "collectionmanifest":
      return lname === "artifact-collection-manifest.json" ? { kind: "manifest" } : { kind: "ignored", reason: "manifest companion file" };
    case "commands":
      return /\.(txt|tsv|json)$/.test(lname) ? artifact("mac_command_output") : { kind: "ignored", reason: "not a command output file" };
    case "processes":
      return lname === "processes.tsv" ? artifact("mac_processes") : { kind: "ignored", reason: "unrecognized Processes file" };
    case "timeline":
      return lname === "bodyfile.txt" ? artifact("mac_bodyfile") : { kind: "ignored", reason: "unrecognized Timeline file" };
    case "logs":
      if ((parts[1] ?? "").toLowerCase().endsWith(".logarchive")) return { kind: "unsupported", label: "Unified log archive — open with log show --archive on a Mac" };
      return { kind: "log", label: lname.startsWith("unifiedlog-") ? "macos-unifiedlog" : "syslog", gzip: lname.endsWith(".gz") };
    case "files":
      break;
    default:
      return { kind: "ignored", reason: "not a recognized macOS collector folder" };
  }

  // Files/<absolute path>; /private/{etc,var,tmp} are what /etc, /var and /tmp point to.
  const abs = ("/" + parts.slice(1).join("/")).replace(/^\/private\/(etc|var|tmp)\//, "/$1/");
  const home = abs.match(/^\/Users\/([^/]+)\//);
  const user = home ? home[1] : abs.startsWith("/var/root/") ? "root" : null;

  for (const [db, role] of Object.entries(MAC_DATABASES)) {
    if (lname === db) return artifact(role, user);
    if (lname === `${db}-wal`) return { kind: "sidecar", sidecar: "log1", attachTo: relPath.slice(0, -4) };
    if (lname === `${db}-shm`) return { kind: "sidecar", sidecar: "log2", attachTo: relPath.slice(0, -4) };
  }
  if (/^\/var\/db\/dslocal\/nodes\/[^/]+\/(users|groups)\/[^/]+\.plist$/.test(abs)) return artifact("mac_accounts");
  if (abs === "/etc/sudoers" || abs.startsWith("/etc/sudoers.d/")) return artifact("mac_sudoers");
  if (/^(\/System\/Volumes\/Data)?\/\.fseventsd\/[0-9a-f]{16}$/.test(abs)) return artifact("mac_fsevents");
  if (abs.startsWith("/var/log/") || /\/var\/log\/(nginx|httpd|apache2)\//.test(abs)) return { kind: "log", label: macLogLabel(abs), gzip: lname.endsWith(".gz") };
  if (lname.endsWith(".btm")) return { kind: "unsupported", label: "Background Task Management database (Core reads the collector's sfltool dumpbtm output instead)" };
  if (/\/Library\/Launch(Agents|Daemons)\/[^/]+\.plist$/.test(abs)) return artifact("mac_launch_item", user);
  if (HISTORY_FILES.has(name) || /\/\.(zsh|bash)_sessions\/[^/]+\.history(new)?$/.test(abs)) return artifact("mac_shell_history", user);
  if (/\/\.ssh\/authorized_keys2?$/.test(abs)) return artifact("mac_authorized_keys", user);
  if (/\/\.ssh\/known_hosts$/.test(abs)) return artifact("mac_known_hosts", user);
  if (abs === "/etc/crontab" || /^\/var\/at\/(tabs|jobs)\/[^/.][^/]*$/.test(abs)) return artifact("mac_cron", user);
  if (lname.endsWith(".plist")) return artifact("mac_plist", user);
  return artifact("mac_config_file", user);
}

/** The collector's artifacts\<folder> outputs other than WindowsArtifacts. */
function classifyHostExtra(parts: string[]): CollectorClassification {
  const lower = parts.map((p) => p.toLowerCase());
  const lname = lower[lower.length - 1] ?? "";
  const relPath = parts.join("/");
  const extra = (): CollectorClassification => ({ kind: "artifact", role: "collector_extra", groupKey: relPath, profileName: null, provenance: null });
  switch (lower[0]) {
    case "log4j":
      return lname.endsWith(".txt") ? extra() : { kind: "ignored", reason: "not a LOG4J scan result" };
    case "grouppolicy":
      return lname.endsWith(".html") ? extra() : { kind: "ignored", reason: "not a GPResult report" };
    case "ram":
      if (lname.endsWith(".html") || lname === "clipboard.txt") return extra();
      return { kind: "unsupported", label: "Memory image — upload via RAM Analysis" };
    case "evtx":
      return { kind: "unsupported", label: "Event logs — upload via Log Analysis (raw .evtx and LogChannels\\*.log are supported)" };
    case "iislogs":
    case "tomcatlogs":
      return { kind: "unsupported", label: "Web server logs — upload via Log Analysis" };
    case "pcap":
      return { kind: "unsupported", label: "Packet capture — upload via PCAP Analysis" };
    default:
      return { kind: "ignored", reason: "not a recognized collector artifact folder" };
  }
}

/** classifyCollectorPath() for a role Core recognizes but this deployment's
 * intake doesn't upload yet folds into "unsupported" here, so callers never
 * have to consult SUPPORTED_COLLECTOR_ROLES themselves. */
export function classifyForUpload(relPath: string): CollectorClassification {
  const c = classifyCollectorPath(relPath);
  if (c.kind === "artifact" && !SUPPORTED_COLLECTOR_ROLES.has(c.role)) {
    return { kind: "unsupported", label: c.role };
  }
  return c;
}
