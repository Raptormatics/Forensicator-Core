#!/usr/bin/env python3
"""
Windows artifacts added in Live Forensicator v4.5.0 (-WINARTIFACTS), other
than the two ESE databases (User Access Logging, WebCacheV01.dat), which
win-ese-parse.py reads. See collector-layout.ts for the folder each role
comes from. Invoked as:

    win-host-parse.py <file> <role> <path relative to WindowsArtifacts> [<image dir> [<-wal file> [<-shm file>]]]

  scheduled_task   ScheduledTasks/Tasks/... task XML, ScheduledTasks/Legacy/*.job
  pca_log          PCA/PcaAppLaunchDic.txt, PCA/PcaGeneralDb0|1.txt
  setupapi_log     SetupAPI/setupapi*.log (device installation sections)
  browser_db       Browsers/<user>/<browser>/<profile>/<file>: Chromium History,
                   Shortcuts, Top Sites, Bookmarks, Web Data, Cookies; Firefox
                   places.sqlite, cookies.sqlite, formhistory.sqlite,
                   sessionstore*.jsonlz4 (-wal/-shm passed alongside)
  rdp_cache        RDPCache/<user>/Cache????.bin, bcache*.bmc -> tile collages (PNG)
  thumbcache_db    Thumbcache/<user>/thumbcache_*.db, iconcache_*.db -> images
  ps_transcript    PowerShellTranscripts/.../PowerShell_transcript*.txt
  openssh_file     OpenSSH/Server/..., OpenSSH/Users/<user>/...
  hosts_file       Network/etc/hosts, lmhosts, networks
  firewall_log     Network/Firewall/pfirewall.log[.old]
  wlan_profile     WLAN/<interface>/<profile>.xml (keys already redacted by the collector)
  sccm_log         SCCM/Logs/*.log|*.lo_ (CMTrace format)
  wsl_file         WSL/<user>/<distro>/rootfs/<path>, WSL/.../.wslconfig, WSL/wsl-distributions.csv

Every record's `details` starts with `findings` — a comma-separated list of
suspicious traits ("" when none) — which the built-in rules match through
the rule subject's summary ("findings=...hidden_task...") and the host
artifacts page lists first.

Images (RDP tile collages, thumbcache entries) are written into <image dir>
as <name>.png/.jpg/.bmp and named in the record's details.image; the
record's own row is served through /api/host-artifacts/records/<id>/image.

Standard library only. Emits `record` rows (forensicator_records.py).
"""
import csv
import importlib.util
import io
import json
import os
import re
import shutil
import sqlite3
import struct
import sys
import tempfile
import xml.etree.ElementTree as ET
import zlib
from datetime import datetime, timedelta, timezone

from forensicator_records import emit_error, emit_record, extract_iocs, filetime_to_iso, first, read_text

_spec = importlib.util.spec_from_file_location("linux_parse", os.path.join(os.path.dirname(os.path.abspath(__file__)), "linux-parse.py"))
lp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lp)

ROW_CAP = 50000
IMAGE_CAP = 3000


def details(findings, **kw):
    out = {"findings": ",".join(dict.fromkeys(f for f in findings if f))}
    out.update({k: v for k, v in kw.items() if v is not None and v != "" and v != []})
    return out


def iso(dt):
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z") if dt else None


def local_iso(text, fmt):
    """A timestamp the host wrote in its own local time, with no zone: kept
    as written and marked "Z" so it isn't shifted to the Core server's zone;
    every such record also says local_time=true."""
    try:
        return datetime.strptime(text.strip(), fmt).isoformat() + "Z"
    except (ValueError, AttributeError):
        return None


def user_from_rel(rel, top):
    parts = rel.split("/")
    return parts[1] if len(parts) > 2 and parts[0].lower() == top.lower() else None


# ── Command-line traits (scheduled tasks, transcripts, SCCM, PCA) ─────────
WIN_TRAITS = [
    ("encoded_command", re.compile(r"\s-(e|en|enc|enco|encod|encode|encoded|encodedcommand|ec)\s+[A-Za-z0-9+/=]{20,}", re.I)),
    ("download_cradle", re.compile(r"downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b\s+http|net\.webclient|start-bitstransfer|bitsadmin\s+/transfer|certutil[^|]*-urlcache|curl(\.exe)?\s+[^|]*https?://|wget\s+https?://", re.I)),
    ("invoke_expression", re.compile(r"\biex\b|invoke-expression|\[scriptblock\]::create", re.I)),
    ("amsi_or_logging_bypass", re.compile(r"amsiutils|amsiinitfailed|amsi\.dll|set-psreadlineoption\s+-historysavestyle\s+savenothing|scriptblocklogging|etweventprovider|-executionpolicy\s+bypass|\s-ep\s+bypass", re.I)),
    ("defender_tampering", re.compile(r"set-mppreference|add-mppreference\s+[^|]*-exclusion|disablerealtimemonitoring|disableantispyware|uninstall-windowsfeature\s+windows-defender", re.I)),
    ("credential_access", re.compile(r"mimikatz|sekurlsa|lsadump|procdump[^|]*lsass|comsvcs(\.dll)?[^|]*minidump|ntds\.dit|reg(\.exe)?\s+save\s+hklm\\(sam|security|system)|vaultcmd|get-credential|convertto-securestring\s+[^|]*-asplaintext", re.I)),
    ("lolbin", re.compile(r"(^|[\\/\s\"'])(mshta|rundll32|regsvr32|wscript|cscript|certutil|bitsadmin|msiexec|installutil|regasm|regsvcs|msbuild|cmstp|wmic|forfiles|pcalua|hh|odbcconf|mavinject)(\.exe)?([\s\"']|$)", re.I)),
    ("hidden_window", re.compile(r"-w(indowstyle)?\s+h(idden)?\b|-nop\b.*-w\s+1|/min\b", re.I)),
    ("user_writable_path", re.compile(r"\\(users\\[^\\]+\\(appdata|downloads|desktop|documents)|programdata|windows\\temp|\$recycle\.bin|users\\public|perflogs)\\|%(appdata|localappdata|temp|tmp|public|programdata)%", re.I)),
    ("remote_access_tool", re.compile(r"\b(anydesk|teamviewer|screenconnect|connectwise|rustdesk|atera|splashtop|ngrok|chisel|plink|frpc)\b", re.I)),
    ("attack_tool", re.compile(r"\b(cobaltstrike|beacon\.exe|meterpreter|sliver|rubeus|sharphound|bloodhound|kerbrute|psexec|impacket|crackmapexec|nxc\.exe|lazagne|adfind|nltest\s+/domain_trusts)\b", re.I)),
    ("account_change", re.compile(r"net(1)?(\.exe)?\s+(user|localgroup)\s+[^|]*\s/add|add-localgroupmember|new-localuser", re.I)),
    ("shadow_copy_or_backup_deletion", re.compile(r"vssadmin[^|]*delete\s+shadows|wmic[^|]*shadowcopy\s+delete|wbadmin[^|]*delete|bcdedit[^|]*recoveryenabled\s+no", re.I)),
    ("log_clearing", re.compile(r"wevtutil(\.exe)?\s+(cl|clear-log)|clear-eventlog|remove-item[^|]*\\winevt\\logs", re.I)),
]


# Traits that stay meaningful on Windows' own built-in tasks.
STRONG_TRAITS = {"encoded_command", "download_cradle", "invoke_expression", "amsi_or_logging_bypass", "defender_tampering", "credential_access",
                 "user_writable_path", "remote_access_tool", "attack_tool", "account_change", "shadow_copy_or_backup_deletion", "log_clearing"}


def win_traits(text):
    if not text:
        return []
    return [name for name, rx in WIN_TRAITS if rx.search(text)]


# ── Scheduled tasks ──────────────────────────────────────────────────────
TASK_NS = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"


def _t(el, path):
    if el is None:
        return None
    found = el.find("/".join(TASK_NS + p for p in path.split("/")))
    return found.text.strip() if found is not None and found.text else None


def parse_task_xml(path, rel):
    text, _ = read_text(path)
    text = re.sub(r'^\s*<\?xml[^>]*\?>', "", text.lstrip("\ufeff"))
    root = ET.fromstring(text)
    task_path = "\\" + "\\".join(rel.split("/")[2:])
    reg = root.find(TASK_NS + "RegistrationInfo")
    author, date, desc, uri = _t(reg, "Author"), _t(reg, "Date"), _t(reg, "Description"), _t(reg, "URI")
    settings = root.find(TASK_NS + "Settings")
    hidden = (_t(settings, "Hidden") or "").lower() == "true"
    enabled = (_t(settings, "Enabled") or "true").lower() != "false"
    principals = [{"id": p.get("id"), "user": _t(p, "UserId") or _t(p, "GroupId"), "run_level": _t(p, "RunLevel"), "logon_type": _t(p, "LogonType")}
                  for p in root.iter(TASK_NS + "Principal")]
    run_as = next((p["user"] for p in principals if p["user"]), None)
    triggers = []
    tr = root.find(TASK_NS + "Triggers")
    if tr is not None:
        for t in tr:
            triggers.append({k: v for k, v in {
                "type": t.tag.replace(TASK_NS, ""), "start": _t(t, "StartBoundary"), "enabled": _t(t, "Enabled"),
                "user": _t(t, "UserId"), "delay": _t(t, "Delay"),
                "interval": _t(t, "Repetition/Interval"), "subscription": (_t(t, "Subscription") or "")[:500] or None,
            }.items() if v})
    actions = []
    ac = root.find(TASK_NS + "Actions")
    if ac is not None:
        for a in ac:
            kind = a.tag.replace(TASK_NS, "")
            if kind == "Exec":
                actions.append({"type": "Exec", "command": _t(a, "Command"), "arguments": _t(a, "Arguments"), "working_directory": _t(a, "WorkingDirectory")})
            elif kind == "ComHandler":
                actions.append({"type": "ComHandler", "class_id": _t(a, "ClassId"), "data": (_t(a, "Data") or "")[:500] or None})
            else:
                actions.append({"type": kind})
    microsoft = task_path.lower().startswith("\\microsoft\\")
    trig_types = ",".join(t["type"] for t in triggers) or None
    for a in actions or [{"type": "none"}]:
        cmdline = " ".join(x for x in (a.get("command"), a.get("arguments")) if x)
        found = win_traits(cmdline)
        # Windows' own tasks: many are hidden, run rundll32 or live under
        # Defender's platform folder in ProgramData — only strong traits count.
        defender_platform = re.search(r"\\ProgramData\\Microsoft\\Windows Defender\\Platform\\", cmdline, re.I)
        if microsoft or defender_platform:
            found = [f for f in found if f in STRONG_TRAITS and not (f == "user_writable_path" and defender_platform)]
        elif hidden:
            found.append("hidden_task")
        if not microsoft and author and re.search(r"microsoft", author, re.I) is None and a.get("type") == "Exec" \
                and re.search(r"(^|[\\\"])(powershell|pwsh|cmd)(\.exe)?([\s\"]|$)", cmdline, re.I):
            found.append("script_host_action")
        if microsoft and not defender_platform and a.get("type") == "Exec" and cmdline and not re.search(r"%(windir|systemroot|programfiles|programfiles\(x86\)|commonprogramfiles)%|\\windows\\|program files|^\"?[a-z0-9_.-]+(\.exe)?\"?(\s|$)", cmdline, re.I):
            found.append("microsoft_folder_unusual_action")
        title = f"{task_path}: {cmdline or a.get('class_id') or a['type']}"
        emit_record("scheduled_task_action", title[:2000], timestamp=_task_date(date), path=a.get("command"),
                    user=run_as, process=cmdline or None,
                    details=details(found, task=task_path, uri=uri, author=author, registration_date=date, description=(desc or "")[:500] or None,
                                    enabled=enabled, hidden=hidden, action_type=a["type"], class_id=a.get("class_id"),
                                    arguments=a.get("arguments"), working_directory=a.get("working_directory"),
                                    triggers=triggers[:20], trigger_types=trig_types, principals=principals[:5], source_file=rel))


def _task_date(value):
    if not value:
        return None
    v = value.strip()
    if re.search(r"(Z|[+-]\d\d:\d\d)$", v):
        try:
            return iso(datetime.fromisoformat(v.replace("Z", "+00:00")))
        except ValueError:
            return None
    return local_iso(v.split(".")[0], "%Y-%m-%dT%H:%M:%S")


def _job_str(data, off):
    n = struct.unpack_from("<H", data, off)[0]
    s = data[off + 2: off + 2 + n * 2].decode("utf-16-le", errors="replace").rstrip("\x00")
    return s, off + 2 + n * 2


def parse_job(path, rel):
    data = open(path, "rb").read()
    if len(data) < 70:
        raise ValueError("too short for a .job file")
    st = struct.unpack_from("<8H", data, 52)        # last run SYSTEMTIME
    last_run = None
    if st[0] > 1990:
        try:
            last_run = datetime(st[0], st[1], st[3], st[4], st[5], st[6]).isoformat() + "Z"
        except ValueError:
            pass
    exit_code = struct.unpack_from("<I", data, 44)[0]
    off = 70
    app, off = _job_str(data, off)
    params, off = _job_str(data, off)
    workdir, off = _job_str(data, off)
    author, off = _job_str(data, off)
    comment, off = _job_str(data, off)
    cmdline = f"{app} {params}".strip()
    found = win_traits(cmdline) + ["legacy_job_file"]
    emit_record("scheduled_task_action", f"{os.path.basename(rel)}: {cmdline}", timestamp=last_run, path=app or None, process=cmdline or None,
                details=details(found, task=os.path.basename(rel), author=author, comment=comment[:500], working_directory=workdir,
                                last_run_local_time=last_run, last_exit_code=exit_code, local_time=True, source_file=rel))


def parse_scheduled_task(path, rel):
    if rel.lower().endswith(".job"):
        parse_job(path, rel)
    else:
        parse_task_xml(path, rel)


# ── Program Compatibility Assistant ──────────────────────────────────────
def parse_pca(path, rel):
    text, _ = read_text(path)
    name = os.path.basename(rel).lower()
    n = 0
    for line in text.splitlines():
        if not line.strip():
            continue
        cols = line.split("|")
        if name.startswith("pcaapplaunchdic") and len(cols) >= 2:
            exe, ts = cols[0].strip(), cols[1].strip()
            found = [f for f in win_traits(exe) if f != "lolbin"]
            emit_record("pca_app_launch", f"Launched {exe}", timestamp=_pca_ts(ts), path=exe,
                        details=details(found, executable=exe, source_file=rel, note="Last launch time (UTC) recorded by the Program Compatibility Assistant"))
        elif len(cols) >= 8:
            ts, rtype, exe, desc, vendor, ver, prog_id, message = cols[:8]
            found = [f for f in win_traits(exe) if f != "lolbin"]
            emit_record("pca_compat_event", f"{message.strip() or 'PCA event'}: {exe.strip()}", timestamp=_pca_ts(ts), path=exe.strip(),
                        details=details(found, executable=exe.strip(), description=desc.strip(), vendor=vendor.strip(), version=ver.strip(),
                                        program_id=prog_id.strip(), message=message.strip(), record_type=rtype.strip(), source_file=rel))
        else:
            continue
        n += 1
        if n >= ROW_CAP:
            emit_error("PCA row cap reached")
            return


def _pca_ts(ts):
    try:
        return datetime.strptime(ts.strip()[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).isoformat().replace("+00:00", "Z")
    except ValueError:
        return None


# ── SetupAPI ─────────────────────────────────────────────────────────────
SECTION_RE = re.compile(r"^>>>\s+\[(.+)\]\s*$")
START_RE = re.compile(r"^>>>\s+Section start (\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})")
USBSTOR_RE = re.compile(r"USBSTOR\\(?P<type>[^&\\]+)&Ven_(?P<vendor>[^&\\]*)&Prod_(?P<product>[^&\\]*)(&Rev_(?P<rev>[^\\]*))?\\(?P<serial>[^\]\s]+)", re.I)
STORAGE_HINT = re.compile(r"USBSTOR\\|SWD\\WPDBUSENUM|WPDBUSENUMROOT|SCSI\\DISK|STORAGE\\VOLUME|USB\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4}\\|SD\\|MTP", re.I)


def parse_setupapi(path, rel):
    text, _ = read_text(path, 256 * 1024 * 1024)
    lines = text.splitlines()
    n = 0
    for i, line in enumerate(lines):
        m = SECTION_RE.match(line)
        if not m:
            continue
        section = m.group(1)
        if not re.match(r"(Device Install|Install Device|Setup Import Driver Package|Delete Device)", section, re.I):
            continue
        ts = None
        if i + 1 < len(lines):
            s = START_RE.match(lines[i + 1])
            if s:
                ts = local_iso(s.group(1), "%Y/%m/%d %H:%M:%S")
        device = section.split(" - ", 1)[1].strip() if " - " in section else section
        found = []
        u = USBSTOR_RE.search(device)
        if u or STORAGE_HINT.search(device):
            found.append("removable_storage")
        action = section.split(" - ", 1)[0].strip()
        emit_record("setupapi_device_install", f"{action}: {device}", timestamp=ts,
                    details=details(found, device_id=device, section=action, local_time=True, line_number=i + 1, source_file=rel,
                                    usb_type=u.group("type") if u else None, vendor=u.group("vendor").replace("_", " ").strip() if u else None,
                                    product=u.group("product").replace("_", " ").strip() if u else None,
                                    revision=u.group("rev") if u and u.group("rev") else None, serial=u.group("serial") if u else None,
                                    note="Section start is the host's local time: for a device install, the first time this device was connected"))
        n += 1
        if n >= ROW_CAP:
            emit_error("SetupAPI row cap reached")
            return


# ── Browser databases ────────────────────────────────────────────────────
CHROME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def chrome_ts(us):
    try:
        us = int(us)
    except (TypeError, ValueError):
        return None
    if us <= 0 or us > 2 ** 62:
        return None
    try:
        return iso(CHROME_EPOCH + timedelta(microseconds=us))
    except OverflowError:
        return None


def prtime(us):
    try:
        us = int(us)
    except (TypeError, ValueError):
        return None
    if us <= 0:
        return None
    try:
        return iso(datetime.fromtimestamp(us / 1_000_000, tz=timezone.utc))
    except (OverflowError, OSError, ValueError):
        return None


def open_sqlite_copy(path, wal, shm, tmp):
    """SQLite opened from a private copy, with its -wal (and -shm) named so
    SQLite applies the uncheckpointed frames; the evidence file is never
    touched."""
    db = os.path.join(tmp, "db.sqlite")
    shutil.copyfile(path, db)
    if wal and os.path.isfile(wal) and os.path.getsize(wal) > 0:
        shutil.copyfile(wal, db + "-wal")
        if shm and os.path.isfile(shm):
            shutil.copyfile(shm, db + "-shm")
    con = sqlite3.connect(db)
    con.row_factory = sqlite3.Row
    con.text_factory = lambda b: b.decode("utf-8", errors="replace")
    return con


def tables(con):
    return {r[0].lower() for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def browser_identity(rel):
    parts = rel.split("/")   # Browsers/<user>/<browser>/<profile>/<file>
    if len(parts) >= 5:
        return parts[1], parts[2], parts[3]
    if len(parts) >= 3:
        return parts[1], parts[2], None
    return None, None, None


RISKY_DOWNLOAD = re.compile(r"\.(exe|dll|scr|msi|msix|appx|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|lnk|iso|img|vhd|vhdx|zip|7z|rar|jar|one|xll|cpl)$", re.I)


def parse_chromium(con, rel, user, browser, profile):
    t = tables(con)
    base = {"browser": browser, "profile": profile, "source_file": rel}
    n = 0
    if "urls" in t and "visits" in t:
        for r in con.execute("SELECT v.visit_time, v.transition, v.visit_duration, u.url, u.title, u.visit_count, u.typed_count "
                             "FROM visits v JOIN urls u ON u.id = v.url ORDER BY v.visit_time DESC LIMIT ?", (ROW_CAP,)):
            typed = (r["transition"] & 0xFF) == 1
            emit_record("browser_visit", f"{r['title'] or r['url']}"[:500], timestamp=chrome_ts(r["visit_time"]), user=user, url=r["url"],
                        details=details([], title=r["title"], visit_count=r["visit_count"], typed=typed or None, typed_count=r["typed_count"],
                                        duration_seconds=round((r["visit_duration"] or 0) / 1e6, 1) or None, **base))
            n += 1
    elif "urls" in t:
        for r in con.execute("SELECT url, title, visit_count, last_visit_time FROM urls ORDER BY last_visit_time DESC LIMIT ?", (ROW_CAP,)):
            emit_record("browser_visit", f"{r['title'] or r['url']}"[:500], timestamp=chrome_ts(r["last_visit_time"]), user=user, url=r["url"],
                        details=details([], title=r["title"], visit_count=r["visit_count"], **base))
    if "downloads" in t:
        cols = {c[1] for c in con.execute("PRAGMA table_info(downloads)")}
        url_sel = "(SELECT url FROM downloads_url_chains c WHERE c.id = d.id ORDER BY chain_index DESC LIMIT 1)" if "downloads_url_chains" in t else "NULL"
        extra = ", ".join(c for c in ("tab_url", "referrer", "mime_type", "danger_type", "opened", "last_access_time") if c in cols)
        q = f"SELECT d.target_path, d.start_time, d.end_time, d.total_bytes, d.state, {url_sel} AS url{', ' + extra if extra else ''} FROM downloads d"
        for r in con.execute(q):
            r = dict(r)
            target = r.get("target_path") or ""
            found = ["executable_or_container_download"] if RISKY_DOWNLOAD.search(target) else []
            # Chrome's DownloadDangerType. Safe Browsing verdicts: 2 dangerous
            # URL, 3 dangerous content, 7 dangerous host, 8 potentially
            # unwanted, 16 opened despite a deep-scan verdict, 19 account
            # compromise. 4 "maybe dangerous" and 5 "uncommon" only mean the
            # file was not (fully) vouched for: large ISOs and niche
            # installers get them routinely. 0 safe, 1 "dangerous file type"
            # (every .exe) and 6 "user kept it" are routine.
            danger = r.get("danger_type")
            if danger in (2, 3, 7, 8, 16, 19):
                found.append("safe_browsing_warning")
            elif danger in (4, 5):
                found.append("uncommon_download")
            emit_record("browser_download", f"Downloaded {os.path.basename(target) or r.get('url')}", timestamp=chrome_ts(r.get("start_time")),
                        path=target or None, user=user, url=r.get("url"),
                        details=details(found, target_path=target, end_time=chrome_ts(r.get("end_time")), total_bytes=r.get("total_bytes"),
                                        tab_url=r.get("tab_url"), referrer=r.get("referrer"), mime_type=r.get("mime_type"),
                                        danger_type=r.get("danger_type"), opened=r.get("opened"), state=r.get("state"), **base))
    if "keyword_search_terms" in t and "urls" in t:
        for r in con.execute("SELECT k.term, u.url, u.last_visit_time FROM keyword_search_terms k JOIN urls u ON u.id = k.url_id LIMIT ?", (ROW_CAP,)):
            emit_record("browser_search", f"Searched: {r['term']}", timestamp=chrome_ts(r["last_visit_time"]), user=user, url=r["url"],
                        details=details([], term=r["term"], **base))
    if "omni_box_shortcuts" in t:
        for r in con.execute("SELECT text, url, contents, last_access_time, number_of_hits FROM omni_box_shortcuts LIMIT ?", (ROW_CAP,)):
            emit_record("browser_shortcut", f"Typed \"{r['text']}\" -> {r['url']}", timestamp=chrome_ts(r["last_access_time"]), user=user, url=r["url"],
                        details=details([], typed_text=r["text"], contents=r["contents"], hits=r["number_of_hits"], **base))
    if "top_sites" in t:
        for r in con.execute("SELECT * FROM top_sites"):
            r = dict(r)
            emit_record("browser_top_site", r.get("title") or r.get("url"), user=user, url=r.get("url"),
                        details=details([], rank=r.get("url_rank"), title=r.get("title"), **base))
    if "autofill" in t:
        for r in con.execute("SELECT name, value, count, date_created, date_last_used FROM autofill LIMIT ?", (ROW_CAP,)):
            emit_record("browser_autofill", f"{r['name']} = {r['value']}"[:500], timestamp=prtime((r["date_last_used"] or 0) * 1_000_000), user=user,
                        details=details([], field=r["name"], value=r["value"], count=r["count"],
                                        first_used=prtime((r["date_created"] or 0) * 1_000_000), **base))
    if "cookies" in t:
        cols = {c[1] for c in con.execute("PRAGMA table_info(cookies)")}
        la = "last_access_utc" if "last_access_utc" in cols else "creation_utc"
        for r in con.execute(f"SELECT host_key, name, path, creation_utc, {la} AS la, expires_utc, is_secure, is_httponly FROM cookies LIMIT ?", (ROW_CAP,)):
            emit_record("browser_cookie", f"{r['host_key']} {r['name']}", timestamp=chrome_ts(r["la"]), user=user, url=f"https://{r['host_key'].lstrip('.')}{r['path']}",
                        details=details([], host=r["host_key"], name=r["name"], created=chrome_ts(r["creation_utc"]), expires=chrome_ts(r["expires_utc"]),
                                        secure=bool(r["is_secure"]), http_only=bool(r["is_httponly"]), note="Cookie values are never stored", **base))
    return n


def parse_firefox(con, rel, user, browser, profile):
    t = tables(con)
    base = {"browser": browser, "profile": profile, "source_file": rel}
    if "moz_historyvisits" in t and "moz_places" in t:
        for r in con.execute("SELECT v.visit_date, v.visit_type, p.url, p.title, p.visit_count FROM moz_historyvisits v "
                             "JOIN moz_places p ON p.id = v.place_id ORDER BY v.visit_date DESC LIMIT ?", (ROW_CAP,)):
            emit_record("browser_visit", f"{r['title'] or r['url']}"[:500], timestamp=prtime(r["visit_date"]), user=user, url=r["url"],
                        details=details([], title=r["title"], visit_count=r["visit_count"], typed=(r["visit_type"] == 2) or None, **base))
    if "moz_annos" in t and "moz_anno_attributes" in t:
        q = ("SELECT p.url, a.content, a.dateAdded FROM moz_annos a JOIN moz_anno_attributes n ON n.id = a.anno_attribute_id "
             "JOIN moz_places p ON p.id = a.place_id WHERE n.name = 'downloads/destinationFileURI'")
        for r in con.execute(q):
            target = re.sub(r"^file:///", "", r["content"] or "").replace("/", "\\")
            try:
                from urllib.parse import unquote
                target = unquote(target)
            except Exception:  # noqa: BLE001
                pass
            found = ["executable_or_container_download"] if RISKY_DOWNLOAD.search(target) else []
            emit_record("browser_download", f"Downloaded {os.path.basename(target)}", timestamp=prtime(r["dateAdded"]), path=target or None, user=user, url=r["url"],
                        details=details(found, target_path=target, **base))
    if "moz_bookmarks" in t and "moz_places" in t:
        for r in con.execute("SELECT b.title, b.dateAdded, p.url FROM moz_bookmarks b JOIN moz_places p ON p.id = b.fk WHERE b.type = 1 LIMIT ?", (ROW_CAP,)):
            emit_record("browser_bookmark", r["title"] or r["url"], timestamp=prtime(r["dateAdded"]), user=user, url=r["url"], details=details([], **base))
    if "moz_cookies" in t:
        for r in con.execute("SELECT host, name, path, creationTime, lastAccessed, expiry, isSecure, isHttpOnly FROM moz_cookies LIMIT ?", (ROW_CAP,)):
            emit_record("browser_cookie", f"{r['host']} {r['name']}", timestamp=prtime(r["lastAccessed"]), user=user, url=f"https://{r['host'].lstrip('.')}{r['path']}",
                        details=details([], host=r["host"], name=r["name"], created=prtime(r["creationTime"]), secure=bool(r["isSecure"]),
                                        http_only=bool(r["isHttpOnly"]), note="Cookie values are never stored", **base))
    if "moz_formhistory" in t:
        for r in con.execute("SELECT fieldname, value, timesUsed, firstUsed, lastUsed FROM moz_formhistory LIMIT ?", (ROW_CAP,)):
            emit_record("browser_form_history", f"{r['fieldname']} = {r['value']}"[:500], timestamp=prtime(r["lastUsed"]), user=user,
                        details=details([], field=r["fieldname"], value=r["value"], times_used=r["timesUsed"], first_used=prtime(r["firstUsed"]), **base))


def parse_bookmarks_json(path, rel, user, browser, profile):
    data = json.loads(read_text(path)[0])

    def walk(node, folder):
        if node.get("type") == "url":
            emit_record("browser_bookmark", node.get("name") or node.get("url"), timestamp=chrome_ts(node.get("date_added")), user=user, url=node.get("url"),
                        details=details([], folder=folder, browser=browser, profile=profile, source_file=rel))
        for c in node.get("children", []) or []:
            walk(c, f"{folder}/{node.get('name', '')}" if node.get("type") == "folder" else folder)

    for name, root in (data.get("roots") or {}).items():
        if isinstance(root, dict):
            walk(root, name)


def lz4_block_decompress(src, size):
    """LZ4 block format (no frame) — what Firefox's mozLz4 files hold."""
    dst = bytearray()
    i, n = 0, len(src)
    while i < n:
        token = src[i]
        i += 1
        lit = token >> 4
        if lit == 15:
            while True:
                b = src[i]
                i += 1
                lit += b
                if b != 255:
                    break
        dst += src[i:i + lit]
        i += lit
        if i >= n:
            break
        offset = src[i] | (src[i + 1] << 8)
        i += 2
        ml = token & 15
        if ml == 15:
            while True:
                b = src[i]
                i += 1
                ml += b
                if b != 255:
                    break
        ml += 4
        start = len(dst) - offset
        if start < 0:
            raise ValueError("bad LZ4 offset")
        for k in range(ml):
            dst.append(dst[start + k])
    return bytes(dst[:size] if size else dst)


def parse_sessionstore(path, rel, user, browser, profile):
    raw = open(path, "rb").read()
    if not raw.startswith(b"mozLz40\x00"):
        raise ValueError("not a mozLz4 file")
    size = struct.unpack_from("<I", raw, 8)[0]
    data = json.loads(lz4_block_decompress(raw[12:], size).decode("utf-8", errors="replace"))
    for state, windows in (("open", data.get("windows") or []), ("closed", data.get("_closedWindows") or [])):
        for w in windows:
            for tab in (w.get("tabs") or []):
                entries = tab.get("entries") or []
                if not entries:
                    continue
                cur = entries[min(max(tab.get("index", len(entries)) - 1, 0), len(entries) - 1)]
                emit_record("browser_session_tab", cur.get("title") or cur.get("url") or "(tab)", timestamp=prtime((tab.get("lastAccessed") or 0) * 1000),
                            user=user, url=cur.get("url"),
                            details=details([], window_state=state, history=[e.get("url") for e in entries][-20:], browser=browser, profile=profile, source_file=rel))


def parse_browser_db(path, rel, wal, shm):
    user, browser, profile = browser_identity(rel)
    name = os.path.basename(rel).lower()
    if name == "bookmarks":
        return parse_bookmarks_json(path, rel, user, browser, profile)
    if name.endswith(".jsonlz4") or name.endswith(".baklz4"):
        return parse_sessionstore(path, rel, user, browser, profile)
    with tempfile.TemporaryDirectory() as tmp:
        con = open_sqlite_copy(path, wal, shm, tmp)
        try:
            if (browser or "").lower() == "firefox":
                parse_firefox(con, rel, user, browser, profile)
            else:
                parse_chromium(con, rel, user, browser, profile)
        finally:
            con.close()


# ── Images: PNG writer, RDP bitmap cache, thumbcache ─────────────────────
def write_png(path, width, height, rgb_rows):
    """rgb_rows: `height` byte strings of width*3 RGB bytes, top row first."""
    raw = b"".join(b"\x00" + r for r in rgb_rows)

    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    with open(path, "wb") as fh:
        fh.write(b"\x89PNG\r\n\x1a\n")
        fh.write(chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)))
        fh.write(chunk(b"IDAT", zlib.compress(raw, 6)))
        fh.write(chunk(b"IEND", b""))


def bgra_to_rgb_rows(data, w, h, bottom_up=True):
    rows = []
    for y in range(h):
        row = data[y * w * 4:(y + 1) * w * 4]
        rgb = bytearray(w * 3)
        rgb[0::3] = row[2::4]
        rgb[1::3] = row[1::4]
        rgb[2::3] = row[0::4]
        rows.append(bytes(rgb))
    return rows[::-1] if bottom_up else rows


def rdp_tiles(path):
    """Yields (key, w, h, rgb_rows) for each uncompressed tile. Cache????.bin
    (RDP 8+): "RDP8bmp\\0" + version, then 12-byte tile headers (key, width,
    height) and 32-bit BGRA pixels, top row first. bcache*.bmc (older clients): 20-byte
    headers; only uncompressed 32-bit tiles are decoded."""
    data = open(path, "rb").read()
    if data[:8] == b"RDP8bmp\x00":
        off = 12
        while off + 12 <= len(data):
            key, w, h = struct.unpack_from("<QHH", data, off)
            off += 12
            size = w * h * 4
            if not (0 < w <= 256 and 0 < h <= 256) or off + size > len(data):
                break
            yield key, w, h, bgra_to_rgb_rows(data[off:off + size], w, h, bottom_up=False)
            off += size
        return
    off = 0
    while off + 20 <= len(data):
        k1, k2, w, h, length, params = struct.unpack_from("<IIHHII", data, off)
        off += 20
        if not (0 < w <= 256 and 0 < h <= 256) or off + length > len(data) or length == 0:
            break
        if length == w * h * 4 and not (params & 0x08):
            yield (k2 << 32) | k1, w, h, bgra_to_rgb_rows(data[off:off + length], w, h)
        off += length


def parse_rdp_cache(path, rel, outdir):
    user = user_from_rel(rel, "RDPCache")
    base = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(rel))
    cols, per_page, tile = 32, 32 * 24, 64
    page, batch, total = 0, [], 0

    def flush(batch, page):
        rows_n = (len(batch) + cols - 1) // cols
        width, height = cols * tile, rows_n * tile
        canvas = [bytearray(width * 3) for _ in range(height)]
        for i, (_k, w, h, rgb) in enumerate(batch):
            cx, cy = (i % cols) * tile, (i // cols) * tile
            for y in range(min(h, tile)):
                canvas[cy + y][cx * 3: cx * 3 + w * 3] = rgb[y][:tile * 3]
        name = f"{base}-collage-{page:03d}.png"
        write_png(os.path.join(outdir, name), width, height, [bytes(r) for r in canvas])
        emit_record("rdp_cache_collage", f"RDP bitmap cache {os.path.basename(rel)}: tiles {page * per_page + 1}-{page * per_page + len(batch)}",
                    user=user, details=details([], image=name, tiles=len(batch), first_tile=page * per_page + 1, page=page + 1,
                                               source_file=rel, note="Tiles in cache order (most recent first in .bin caches), 64 px each, 32 per row"))

    os.makedirs(outdir, exist_ok=True)
    for t in rdp_tiles(path):
        batch.append(t)
        total += 1
        if len(batch) == per_page:
            flush(batch, page)
            page, batch = page + 1, []
            if page * per_page >= IMAGE_CAP * 4:
                emit_error("RDP cache collage cap reached")
                break
    if batch:
        flush(batch, page)
    emit_record("rdp_cache_file", f"RDP bitmap cache {os.path.basename(rel)} ({user or 'unknown user'}): {total} tiles",
                user=user, details=details(["rdp_client_used"] if total else [], tiles=total, collages=page + (1 if batch else 0), source_file=rel,
                                           note="Image tiles of what this user's outbound RDP sessions displayed"))


IMG_MAGIC = ((b"\xff\xd8\xff", "jpg"), (b"\x89PNG", "png"), (b"BM", "bmp"))


def parse_thumbcache(path, rel, outdir):
    user = user_from_rel(rel, "Thumbcache")
    data = open(path, "rb").read()
    if data[:4] != b"CMMM":
        raise ValueError("not a thumbcache/iconcache database")
    version = struct.unpack_from("<I", data, 4)[0]
    off = struct.unpack_from("<I", data, 16)[0] if version >= 0x1F else 24
    kind = "iconcache_image" if os.path.basename(rel).lower().startswith("iconcache") else "thumbcache_image"
    base = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(rel))
    os.makedirs(outdir, exist_ok=True)
    n = 0
    while off + 56 <= len(data) and data[off:off + 4] == b"CMMM":
        size, h64, id_size, pad_size, data_size, width, height = struct.unpack_from("<IQIIIII", data, off + 4)
        if size < 56 or off + size > len(data):
            break
        ident = data[off + 56: off + 56 + id_size].decode("utf-16-le", errors="replace")
        start = off + 56 + id_size + pad_size
        blob = data[start:start + data_size]
        ext = next((e for m, e in IMG_MAGIC if blob.startswith(m)), None)
        if data_size and ext:
            name = f"{base}-{h64:016x}.{ext}"
            with open(os.path.join(outdir, name), "wb") as fh:
                fh.write(blob)
            emit_record(kind, f"{os.path.basename(rel)} {width}x{height} {ident or f'{h64:016x}'}", user=user,
                        details=details([], image=name, cache_id=f"{h64:016x}", width=width, height=height, bytes=data_size, format=ext,
                                        source_file=rel, note="Match cache_id against the Windows Search System_ThumbnailCacheId to find the original file"))
            n += 1
            if n >= IMAGE_CAP:
                emit_error("thumbcache image cap reached")
                break
        off += size


# ── PowerShell transcripts ───────────────────────────────────────────────
HEADER_KEYS = {"start time": "start_time", "username": "username", "runas user": "run_as", "configuration name": "configuration",
               "machine": "machine", "host application": "host_application", "process id": "process_id", "psversion": "ps_version"}


def parse_ps_transcript(path, rel):
    text, _ = read_text(path)
    lines = text.splitlines()
    header, i = {}, 0
    for i, line in enumerate(lines[:60]):
        m = re.match(r"^([A-Za-z ]+):\s*(.*)$", line)
        if m and m.group(1).strip().lower() in HEADER_KEYS:
            header[HEADER_KEYS[m.group(1).strip().lower()]] = m.group(2).strip()
    start = local_iso(header.get("start_time", ""), "%Y%m%d%H%M%S")
    user = header.get("username")
    host_app = header.get("host_application")
    found = win_traits(host_app or "")
    emit_record("ps_transcript_session", f"PowerShell session {user or ''} {host_app or ''}".strip(), timestamp=start, user=user, process=host_app,
                details=details(found, local_time=True, source_file=rel, **header))
    cmd_ts, n = None, 0
    for line in lines:
        m = re.match(r"^Command start time:\s*(\d{14})", line)
        if m:
            cmd_ts = local_iso(m.group(1), "%Y%m%d%H%M%S")
            continue
        m = re.match(r"^PS [^>]{0,260}>\s?(.+)$", line)
        if not m or not m.group(1).strip():
            continue
        cmd = m.group(1).strip()
        found = win_traits(cmd)
        iocs = extract_iocs(cmd)
        emit_record("ps_transcript_command", cmd[:300], timestamp=cmd_ts or start, user=user, process=cmd[:4000],
                    url=first(iocs, "urls"), ip=first(iocs, "ips"),
                    details=details(found, command=cmd[:4000], local_time=True, source_file=rel, host_application=host_app))
        cmd_ts = None
        n += 1
        if n >= ROW_CAP:
            emit_error("transcript command cap reached")
            return


# ── OpenSSH ──────────────────────────────────────────────────────────────
SSHD_KEYS = re.compile(r"^(PasswordAuthentication|PermitRootLogin|PermitEmptyPasswords|PubkeyAuthentication|AuthorizedKeysFile|AuthorizedKeysCommand|"
                       r"Port|ListenAddress|AllowUsers|AllowGroups|DenyUsers|DenyGroups|Match|ForceCommand|Subsystem|GatewayPorts|AllowTcpForwarding|"
                       r"PermitTunnel|PermitOpen|LogLevel|SyslogFacility|ChrootDirectory|PermitUserEnvironment|Banner)\b", re.I)
SSHD_LOG = re.compile(r"(Accepted|Failed) (password|publickey|keyboard-interactive\S*) for (invalid user )?(\S+) from (\S+) port (\d+)|Invalid user (\S+) from (\S+)")


def parse_openssh(path, rel):
    parts = rel.split("/")
    name = parts[-1].lower()
    user = parts[2] if len(parts) > 3 and parts[1].lower() == "users" else None
    shown = ("C:\\ProgramData\\ssh\\" if parts[1].lower() == "server" else f"C:\\Users\\{user}\\.ssh\\") + "\\".join(parts[2 if parts[1].lower() == "server" else 3:])
    if name in ("authorized_keys", "authorized_keys2", "administrators_authorized_keys", "known_hosts", "known_hosts.old", "ssh_known_hosts"):
        # linux-parse.py's SSH parsers, with Windows paths and owner put back
        # (it reads both from a Linux path).
        lp.KIND_PREFIX = "openssh_"
        lp.HOME_PREFIXES = ("C:/Users/", "C:/ProgramData/ssh/")   # the expected places: anything else is "unusual_location"
        orig_emit = lp._emit_record

        def windows_path(kind, *a, **kw):
            kw["path"], kw["user"] = shown, user if name != "administrators_authorized_keys" else "Administrators"
            orig_emit(kind.replace("openssh_ssh_", "openssh_"), *a, **kw)

        lp._emit_record = windows_path
        try:
            if "authorized_keys" in name:
                lp.parse_authorized_keys(path, shown)
            else:
                lp.parse_known_hosts(path, shown)
        finally:
            lp._emit_record = orig_emit
        return
    if name.endswith(".pub"):
        for line in read_text(path)[0].splitlines():
            m = lp.KEY_RE.search(line.strip())
            if m:
                emit_record("openssh_public_key", f"{m.group(1)} {m.group(3) or ''}".strip(), path=shown, user=user,
                            details=details([], key_type=m.group(1), fingerprint=lp.fingerprint(m.group(2)), comment=m.group(3)))
        return
    if parts[-2].lower() == "logs" or name.endswith(".log"):
        n = 0
        for line in read_text(path)[0].splitlines():
            m = SSHD_LOG.search(line)
            if not m:
                continue
            ts_m = re.match(r"^\s*(\d+)\s+(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})", line)
            if m.group(1):
                ok = m.group(1) == "Accepted"
                acct, ip = m.group(4), m.group(5)
                found = [] if ok else ["failed_logon"]
                if m.group(3):
                    found.append("invalid_user")
                emit_record("openssh_auth_event", f"SSH {m.group(1).lower()} {m.group(2)} for {acct} from {ip}", user=acct, ip=ip,
                            timestamp=local_iso(ts_m.group(2), "%Y-%m-%d %H:%M:%S") if ts_m else None,
                            details=details(found, outcome="success" if ok else "failure", method=m.group(2), port=m.group(6), line=line[:1000], local_time=True, source_file=rel))
            else:
                emit_record("openssh_auth_event", f"SSH invalid user {m.group(7)} from {m.group(8)}", user=m.group(7), ip=m.group(8),
                            timestamp=local_iso(ts_m.group(2), "%Y-%m-%d %H:%M:%S") if ts_m else None,
                            details=details(["invalid_user"], outcome="failure", line=line[:1000], local_time=True, source_file=rel))
            n += 1
            if n >= ROW_CAP:
                return
        return
    # sshd_config / ssh_config / user config
    host = None
    for no, line in enumerate(read_text(path)[0].splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        key = s.split(None, 1)[0]
        val = s[len(key):].strip()
        found = []
        if name == "sshd_config":
            if not SSHD_KEYS.match(key):
                continue
            if re.match(r"(PasswordAuthentication|PermitEmptyPasswords|PermitRootLogin|GatewayPorts|PermitTunnel|PermitUserEnvironment)$", key, re.I) and val.lower() in ("yes", "without-password", "prohibit-password") and key.lower() != "permitrootlogin" or \
                    (key.lower() == "permitemptypasswords" and val.lower() == "yes"):
                found.append("permissive_setting")
            if key.lower() == "authorizedkeysfile" and not re.search(r"\.ssh/authorized_keys|administrators_authorized_keys", val, re.I):
                found.append("unusual_authorized_keys_file")
            if key.lower() in ("forcecommand", "authorizedkeyscommand"):
                found += win_traits(val)
            emit_record("openssh_config_line", f"{key} {val}", path=shown, details=details(found, setting=key, value=val, line_number=no, file="sshd_config"))
        else:
            if key.lower() == "host":
                host = val
            if key.lower() in ("host", "hostname", "user", "port", "identityfile", "proxycommand", "proxyjump", "localforward", "remoteforward", "dynamicforward"):
                if key.lower() == "proxycommand":
                    found += win_traits(val)
                emit_record("openssh_client_config", f"{host or '*'}: {key} {val}", path=shown, user=user,
                            ip=val if key.lower() == "hostname" and re.match(r"^\d{1,3}(\.\d{1,3}){3}$", val) else None,
                            details=details(found, host_block=host, setting=key, value=val, line_number=no))


# ── Hosts file, firewall log ─────────────────────────────────────────────
WATCHED_DOMAINS = re.compile(r"(microsoft|windowsupdate|windows\.com|msftncsi|office|live\.com|google|gstatic|apple|amazon|cloudflare|"
                             r"defender|sophos|symantec|norton|mcafee|kaspersky|eset|avast|avg|bitdefender|malwarebytes|trendmicro|crowdstrike|"
                             r"sentinelone|carbonblack|virustotal|github|paypal|bank)", re.I)


def parse_hosts(path, rel):
    name = os.path.basename(rel)
    if name.lower() == "networks":      # "<name> <network>": no host mappings
        return
    for no, line in enumerate(read_text(path)[0].splitlines(), 1):
        s = line.split("#", 1)[0].strip()
        if not s:
            continue
        parts = s.split()
        if len(parts) < 2:
            continue
        ip, names = parts[0], parts[1:]
        found = []
        if ip not in ("127.0.0.1", "::1", "0.0.0.0", "255.255.255.255") and name.lower() == "hosts":
            found.append("non_loopback_mapping")
        if any(WATCHED_DOMAINS.search(h) for h in names):
            found.append("security_or_major_domain_redirected" if ip not in ("127.0.0.1", "::1", "0.0.0.0") else "security_or_major_domain_blocked")
        emit_record("hosts_entry", f"{' '.join(names)} -> {ip}", ip=ip if ip not in ("0.0.0.0",) else None,
                    details=details(found, address=ip, hostnames=names, file=name, line_number=no))


def parse_firewall_log(path, rel):
    fields, n = None, 0
    for line in read_text(path, 512 * 1024 * 1024)[0].splitlines():
        if line.startswith("#Fields:"):
            fields = line[8:].split()
            continue
        if line.startswith("#") or not line.strip() or not fields:
            continue
        rec = dict(zip(fields, line.split()))
        action, direction = rec.get("action", ""), (rec.get("path") or "").upper()
        remote = rec.get("dst-ip") if direction == "SEND" else rec.get("src-ip")
        found = ["dropped"] if action.upper() == "DROP" else []
        emit_record("firewall_connection", f"{action} {rec.get('protocol', '')} {rec.get('src-ip')}:{rec.get('src-port')} -> {rec.get('dst-ip')}:{rec.get('dst-port')} {direction}",
                    timestamp=local_iso(f"{rec.get('date', '')} {rec.get('time', '')}", "%Y-%m-%d %H:%M:%S"), ip=remote if remote and remote != "-" else None,
                    process=rec.get("pid") if rec.get("pid") not in (None, "-") else None,
                    details=details(found, local_time=True, source_file=rel, **{k.replace("-", "_"): v for k, v in rec.items() if v != "-"}))
        n += 1
        if n >= ROW_CAP:
            emit_error("firewall log row cap reached")
            return


# ── WLAN profiles ────────────────────────────────────────────────────────
def parse_wlan(path, rel):
    text, _ = read_text(path)
    text = re.sub(r'^\s*<\?xml[^>]*\?>', "", text.lstrip("\ufeff"))
    text = re.sub(r'\sxmlns(:\w+)?="[^"]*"', "", text)
    root = ET.fromstring(text)
    g = lambda p: (root.findtext(p) or "").strip() or None
    name = g("name")
    ssid = g("SSIDConfig/SSID/name") or name
    auth = g("MSM/security/authEncryption/authentication")
    enc = g("MSM/security/authEncryption/encryption")
    found = ["open_network"] if (auth or "").lower() == "open" and (enc or "").lower() in ("none", "") else []
    parts = rel.split("/")
    emit_record("wlan_profile", f"Wi-Fi network {ssid} ({auth or 'unknown'}/{enc or 'unknown'})",
                details=details(found, ssid=ssid, profile_name=name, ssid_hex=g("SSIDConfig/SSID/hex"), connection_type=g("connectionType"),
                                connection_mode=g("connectionMode"), non_broadcast=g("SSIDConfig/nonBroadcast"), authentication=auth, encryption=enc,
                                use_one_x=g("MSM/security/authEncryption/useOneX"), auto_switch=g("autoSwitch"),
                                interface_guid=parts[1] if len(parts) > 2 else None, key_redacted="REDACTED" in text or None, source_file=rel))


# ── SCCM / MECM client logs ──────────────────────────────────────────────
CMTRACE = re.compile(r'<!\[LOG\[(?P<msg>.*?)\]LOG\]!><time="(?P<time>[\d:.]+)(?P<bias>[+-]\d+)?" date="(?P<date>[\d-]+)" component="(?P<comp>[^"]*)"[^>]*?type="(?P<type>\d)"', re.S)
SCCM_EXEC = re.compile(r"(Executing Command line|Prepared command line|Executing program|Running program|Command line\s*[:=]|Launching|CreateProcess|script.*(executed|running)|Program .* (completed|failed)|exit code)", re.I)
SCCM_EXEC_LOGS = re.compile(r"^(appenforce|execmgr|scripts|ccmscript|mtrmgr|appdiscovery|smsts|updatesdeployment|wuahandler|ccmexec)", re.I)


def parse_sccm(path, rel):
    name = os.path.basename(rel)
    text, _ = read_text(path, 256 * 1024 * 1024)
    exec_log = bool(SCCM_EXEC_LOGS.match(name))
    comps, first_ts, last_ts, total, emitted = {}, None, None, 0, 0
    for m in CMTRACE.finditer(text):
        total += 1
        comp = m.group("comp")
        comps[comp] = comps.get(comp, 0) + 1
        try:
            local = datetime.strptime(f"{m.group('date')} {m.group('time')[:8]}", "%m-%d-%Y %H:%M:%S")
            ts = iso((local + timedelta(minutes=int(m.group("bias") or 0))).replace(tzinfo=timezone.utc))
        except ValueError:
            ts = None
        first_ts = first_ts or ts
        last_ts = ts or last_ts
        msg = m.group("msg").strip()
        if not exec_log or not SCCM_EXEC.search(msg) or emitted >= ROW_CAP:
            continue
        found = win_traits(msg)
        cmd = re.search(r'"([^"]+\.(exe|ps1|cmd|bat|vbs|msi)[^"]*)"|([A-Za-z]:\\[^"]+?\.(exe|ps1|cmd|bat|vbs|msi)\b[^\]]*)', msg, re.I)
        emitted += 1
        emit_record("sccm_execution", msg[:300], timestamp=ts, path=(cmd.group(1) or cmd.group(3)).strip() if cmd else None, process=msg[:4000],
                    details=details(found, log=name, component=comp, severity={"1": "info", "2": "warning", "3": "error"}.get(m.group("type")), message=msg[:4000]))
    emit_record("sccm_log_file", f"{name}: {total} entries", timestamp=last_ts,
                details=details([], log=name, entries=total, first_entry=first_ts, last_entry=last_ts, components=dict(sorted(comps.items(), key=lambda x: -x[1])[:20]),
                                note=None if exec_log else "Summarised only: execution messages are read from AppEnforce, execmgr, Scripts, mtrmgr and related logs"))


# ── WSL ──────────────────────────────────────────────────────────────────
WSL_ROLE = [
    (re.compile(r"^/etc/(passwd|group)$"), "parse_accounts"),
    (re.compile(r"/\.(bash|zsh|python|mysql)_history$|/\.lesshst$|/\.viminfo$"), "parse_shell_history"),
    (re.compile(r"/\.ssh/authorized_keys2?$"), "parse_authorized_keys"),
    (re.compile(r"/\.ssh/known_hosts$"), "parse_known_hosts"),
    (re.compile(r"^/etc/crontab$|^/etc/cron\.d/|^/var/spool/cron/"), "parse_cron"),
]


def parse_wsl(path, rel):
    parts = rel.split("/")
    name = parts[-1]
    if name.lower() == "wsl-distributions.csv":
        with open(path, newline="", encoding="utf-8-sig", errors="replace") as fh:
            for r in csv.DictReader(fh):
                emit_record("wsl_distribution", f"WSL distribution {r.get('DistributionName')} (WSL{r.get('Version') or '?'})", path=r.get("BasePath"),
                            details=details([], **{k.lower(): v for k, v in r.items()}))
        return
    if name.lower() == ".wslconfig":
        for no, line in enumerate(read_text(path)[0].splitlines(), 1):
            s = line.strip()
            if s and not s.startswith(("#", ";")):
                emit_record("wsl_config_line", s, user=parts[1] if len(parts) > 2 else None, details=details([], line=s, line_number=no, source_file=rel))
        return
    try:
        i = [p.lower() for p in parts].index("rootfs")
    except ValueError:
        emit_error(f"unrecognized WSL file {rel}")
        return
    distro = parts[i - 1]
    win_user = parts[1] if parts[1].lower() != "custom" else None
    linux_path = "/" + "/".join(parts[i + 1:])
    lp.KIND_PREFIX = "wsl_"
    lp.HOME_PREFIXES = ("/home/", "/root/")
    for rx, fn in WSL_ROLE:
        if rx.search(linux_path):
            orig_emit = lp._emit_record

            def tagged(kind, *a, **kw):
                d = kw.get("details") or {}
                d.update({"wsl_distribution": distro, "windows_user": win_user, "source_file": rel})
                kw["details"] = d
                orig_emit(kind, *a, **kw)

            lp._emit_record = tagged
            try:
                getattr(lp, fn)(path, "Files" + linux_path)
            finally:
                lp._emit_record = orig_emit
            return
    for no, line in enumerate(read_text(path)[0].splitlines()[:5000], 1):
        if line.strip() and not line.lstrip().startswith("#"):
            emit_record("wsl_config_line", line.strip()[:500], path=linux_path,
                        details=details(win_traits(line), line_number=no, wsl_distribution=distro, windows_user=win_user, source_file=rel))


PARSERS = {
    "scheduled_task": lambda p, r, a: parse_scheduled_task(p, r),
    "pca_log": lambda p, r, a: parse_pca(p, r),
    "setupapi_log": lambda p, r, a: parse_setupapi(p, r),
    "browser_db": lambda p, r, a: parse_browser_db(p, r, a[1] if len(a) > 1 else "", a[2] if len(a) > 2 else ""),
    "rdp_cache": lambda p, r, a: parse_rdp_cache(p, r, a[0]),
    "thumbcache_db": lambda p, r, a: parse_thumbcache(p, r, a[0]),
    "ps_transcript": lambda p, r, a: parse_ps_transcript(p, r),
    "openssh_file": lambda p, r, a: parse_openssh(p, r),
    "hosts_file": lambda p, r, a: parse_hosts(p, r),
    "firewall_log": lambda p, r, a: parse_firewall_log(p, r),
    "wlan_profile": lambda p, r, a: parse_wlan(p, r),
    "sccm_log": lambda p, r, a: parse_sccm(p, r),
    "wsl_file": lambda p, r, a: parse_wsl(p, r),
}


def main():
    if len(sys.argv) < 4:
        emit_error("usage: win-host-parse.py <file> <role> <relative path> [<image dir> [<wal> [<shm>]]]")
        return 1
    path, role, rel = sys.argv[1], sys.argv[2], sys.argv[3].replace("\\", "/")
    rel = re.sub(r"^(.*/)?WindowsArtifacts/", "", rel, flags=re.I)
    parser = PARSERS.get(role)
    if not parser:
        emit_error(f"unknown artifact role: {role}")
        return 1
    try:
        parser(path, rel, sys.argv[4:])
    except Exception as e:  # noqa: BLE001 — report it; the file is marked with the error
        emit_error(f"{rel}: {type(e).__name__}: {e}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
