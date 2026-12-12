#!/usr/bin/env python3
"""
ESE databases collected by Live Forensicator v4.5.0 -WINARTIFACTS — the
same system-python + pyesedb tier as srum-parse.py. Invoked as:

    win-ese-parse.py <file> <role> <path relative to WindowsArtifacts> [<SystemIdentity.mdb>]

  webcache_db  Browsers/<user>/WebCache/WebCacheV01.dat
               History containers -> webcache_visit / webcache_file_access
               ("Visited: user@file:///..." is File Explorer and app file
               access, not only IE/legacy Edge browsing), iedownload ->
               webcache_download, BackgroundTransferApi -> webcache_app_transfer.
               The MSHist* containers repeat History in local time: only
               URLs History doesn't hold are emitted from them.
  ual_db       UAL/Current.mdb, UAL/<GUID>.mdb (Windows Server User Access
               Logging) CLIENTS -> ual_client_access (account, source
               address, role, first/last seen, daily counts), DNS ->
               ual_dns; UAL/SystemIdentity.mdb -> ual_role, ual_system.
               Role GUIDs are named from SystemIdentity.mdb's ROLE_IDS when
               that file is passed, else from the well-known list below.

pyesedb reads a database whose last shutdown wasn't clean (the collector
copies them from a live snapshot); transactions only in the .log files are
not replayed. Emits `record` rows (forensicator_records.py).
"""
import re
import struct
import sys
import uuid
from datetime import datetime, timedelta, timezone

from forensicator_records import emit, emit_error, emit_record, filetime_to_iso

ROW_CAP = 100000

# Column types (libesedb)
BOOL, U8, I16, I32, CURRENCY, FLOAT, DOUBLE, DATETIME, BINARY, TEXT, LONG_BINARY, LONG_TEXT, SLV, U32, I64, GUID, U16 = range(1, 18)

# Documented UAL role GUIDs; any other role is named from SystemIdentity.mdb's
# ROLE_IDS table (passed alongside) or shown as its GUID.
UAL_ROLES = {
    "10a9226f-50ee-49d8-a393-9a501d47ce04": "File Server",
    "4116a14d-3840-4f42-a67f-f2f9ff46eb4c": "Windows Deployment Services",
    "48eed6b2-9cdc-4358-b5a5-8dea3b2f3f6a": "DHCP Server",
    "7cc4b071-292c-4732-97a1-cf9a7301195d": "FAX Server",
    "7fb09bd3-7fe6-435e-8348-7d8aefb6cea3": "Print and Document Services",
    "910cbaf9-b612-4782-a21f-f7c75105434a": "BranchCache",
    "952285d9-edb7-4b6b-9d85-0c09e3da0bbd": "Remote Access",
    "bbd85b29-9dcc-4fd9-865d-3846dcba75c7": "Network Policy and Access Services",
    "c23f1c6a-30a8-41b6-bbf7-f266563dfcd6": "FTP Server",
    "c50fcc83-bc8d-4df5-8a3d-89d7f80f074b": "Active Directory Certificate Services",
    "d6256cf7-98fb-4eb4-aa18-303f1da1f770": "Web Server (IIS)",
    "ad495fc3-0eaa-413d-ba7d-8b13fa7ec598": "Active Directory Domain Services",
    "b4cdd739-089c-417e-878d-855f90081be7": "Active Directory Rights Management Services",
}


def filetime_or_ole(raw):
    """UAL/WebCache datetime columns: an 8-byte FILETIME, or (ESE's own
    DATETIME type) an OLE Automation date double."""
    if raw is None or len(raw) != 8:
        return None
    ft = filetime_to_iso(struct.unpack("<Q", raw)[0])
    if ft:
        return ft
    try:
        d = struct.unpack("<d", raw)[0]
        if 25569 < d < 80000:   # 1970 .. 2119
            return (datetime(1899, 12, 30, tzinfo=timezone.utc) + timedelta(days=d)).isoformat().replace("+00:00", "Z")
    except (struct.error, OverflowError, ValueError):
        pass
    return None


def value(rec, j, ctype):
    try:
        raw = rec.get_value_data(j)
    except Exception:  # noqa: BLE001 — a damaged value shouldn't lose the row
        return None
    if raw is None:
        return None
    try:
        if ctype in (TEXT, LONG_TEXT):
            try:
                return rec.get_value_data_as_string(j)
            except Exception:  # noqa: BLE001
                return raw.decode("utf-16-le" if len(raw) > 1 and raw[1] == 0 else "latin-1", errors="replace").rstrip("\x00")
        if ctype == DATETIME:
            return filetime_or_ole(raw)
        if ctype == GUID:
            return str(uuid.UUID(bytes_le=raw)) if len(raw) == 16 else raw.hex()
        if ctype in (U8, I16, I32, U32, I64, U16, CURRENCY, BOOL):
            return rec.get_value_data_as_integer(j)
        if ctype in (FLOAT, DOUBLE):
            return rec.get_value_data_as_floating_point(j)
    except Exception:  # noqa: BLE001
        pass
    return raw


def rows(table, cap=ROW_CAP):
    cols = [(table.get_column(j).get_name(), table.get_column(j).get_type()) for j in range(table.get_number_of_columns())]
    for r in range(min(table.get_number_of_records(), cap)):
        try:
            rec = table.get_record(r)
        except Exception as e:  # noqa: BLE001
            emit_error(f"{table.get_name()} record {r}: {e}")
            continue
        yield {name: value(rec, j, ctype) for j, (name, ctype) in enumerate(cols)}


def open_db(path):
    try:
        import pyesedb
    except ImportError:
        emit({"type": "not_installed"})
        sys.exit(0)
    f = pyesedb.file()
    f.open(path)
    return f


def table_map(f):
    return {f.get_table(i).get_name(): f.get_table(i) for i in range(f.get_number_of_tables())}


# ── WebCache ─────────────────────────────────────────────────────────────
URL_RE = re.compile(r"^(?::\d{16}: |Visited: |iedownload:|:BackgroundTransferApi:)?(?:(?P<user>[^@/:]+)@)?(?P<url>.*)$")


def webcache_ft(v):
    return filetime_to_iso(v) if isinstance(v, int) else None


def parse_webcache(path, rel):
    f = open_db(path)
    tabs = table_map(f)
    owner = rel.split("/")[1] if rel.lower().startswith("browsers/") else None
    containers = []
    for c in rows(tabs["Containers"]) if "Containers" in tabs else []:
        name = c.get("Name") or ""
        containers.append((c.get("ContainerId"), name, c.get("Directory") or ""))
    seen = set()
    # History first, so the MSHist duplicates can be skipped.
    order = sorted(containers, key=lambda c: (0 if c[1] == "History" else 1 if c[1] == "iedownload" else 2 if c[1].startswith("MSHist") else 3))
    totals = {}
    for cid, name, directory in order:
        tname = f"Container_{cid}"
        if tname not in tabs:
            continue
        kind_base = "history" if name == "History" or name.startswith("MSHist") else name.lower()
        if kind_base not in ("history", "iedownload", "backgroundtransferapi"):
            continue
        app = re.search(r"\\Packages\\([^\\]+)\\", directory)
        app = app.group(1) if app else None
        for r in rows(tabs[tname]):
            raw_url = (r.get("Url") or "").rstrip("\x00")
            if not raw_url:
                continue
            m = URL_RE.match(raw_url)
            url = m.group("url") if m else raw_url
            user = (m.group("user") if m else None) or owner
            if name.startswith("MSHist"):
                if url in seen:
                    continue
                ts, local = webcache_ft(r.get("ModifiedTime")), True
            else:
                seen.add(url)
                ts, local = webcache_ft(r.get("AccessedTime")) or webcache_ft(r.get("ModifiedTime")), None
            base = {"container": name, "container_id": cid, "app_container": app, "access_count": r.get("AccessCount"),
                    "modified": webcache_ft(r.get("ModifiedTime")), "created": webcache_ft(r.get("CreationTime")),
                    "expires": webcache_ft(r.get("ExpiryTime")), "local_time": local, "source_file": rel}
            base = {k: v for k, v in base.items() if v not in (None, "")}
            if kind_base == "history":
                if url.lower().startswith("file:"):
                    from urllib.parse import unquote
                    fpath = unquote(re.sub(r"^file:///?", "", url)).replace("/", "\\")
                    emit_record("webcache_file_access", f"Opened {fpath}", timestamp=ts, path=fpath, user=user,
                                details={"findings": "", "url": url, **base, "note": "File opened through File Explorer, an app or a browser (WebCache history)"})
                else:
                    emit_record("webcache_visit", url[:500], timestamp=ts, user=user, url=url, details={"findings": "", **base})
            elif kind_base == "iedownload":
                emit_record("webcache_download", f"Downloaded {url}", timestamp=ts, user=user, url=url,
                            details={"findings": "", "filename": r.get("Filename"), **base})
            else:
                emit_record("webcache_app_transfer", f"Background transfer by {app or 'an app'}", timestamp=ts, user=user,
                            details={"findings": "", "transfer_id": url, **base})
            totals[kind_base] = totals.get(kind_base, 0) + 1


# ── User Access Logging ──────────────────────────────────────────────────
def ip_from(v):
    if isinstance(v, (bytes, bytearray)):
        if len(v) == 4:
            return ".".join(str(b) for b in v)
        if len(v) == 16:
            import ipaddress
            return str(ipaddress.IPv6Address(bytes(v)))
        try:
            return v.decode("utf-16-le").rstrip("\x00")
        except UnicodeDecodeError:
            return v.hex()
    return v


def role_names(identity_path):
    names = dict(UAL_ROLES)
    if not identity_path:
        return names
    try:
        tabs = table_map(open_db(identity_path))
        for r in rows(tabs.get("ROLE_IDS")) if tabs.get("ROLE_IDS") is not None else []:
            g = str(r.get("RoleGuid") or "").lower()
            if g:
                names[g] = " / ".join(x for x in (r.get("ProductName"), r.get("RoleName")) if x) or names.get(g)
    except Exception as e:  # noqa: BLE001
        emit_error(f"SystemIdentity.mdb: {e}")
    return names


def parse_ual(path, rel, identity_path):
    f = open_db(path)
    tabs = table_map(f)
    name = rel.split("/")[-1]
    if "ROLE_IDS" in tabs or "SYSTEM_IDENTITY" in tabs:
        for r in rows(tabs["ROLE_IDS"]) if "ROLE_IDS" in tabs else []:
            emit_record("ual_role", f"{r.get('ProductName') or ''} {r.get('RoleName') or ''}".strip() or str(r.get("RoleGuid")),
                        details={"findings": "", "role_guid": r.get("RoleGuid"), "product": r.get("ProductName"), "role": r.get("RoleName"), "source_file": rel})
        for r in rows(tabs["SYSTEM_IDENTITY"]) if "SYSTEM_IDENTITY" in tabs else []:
            clean = {k: v for k, v in r.items() if isinstance(v, (str, int, float)) and v not in ("",)}
            emit_record("ual_system", f"UAL system identity {clean.get('SystemDNSHostName') or ''}".strip(), timestamp=clean.get("CreationTime"),
                        details={"findings": "", **clean, "source_file": rel})
        for r in rows(tabs["CHAINED_DATABASES"]) if "CHAINED_DATABASES" in tabs else []:
            emit_record("ual_system", f"UAL database for {r.get('Year')}: {r.get('FileName')}", details={"findings": "", "year": r.get("Year"), "file": r.get("FileName"), "source_file": rel})
        if "CLIENTS" not in tabs:
            return
    roles = role_names(identity_path)
    if "CLIENTS" in tabs:
        for r in rows(tabs["CLIENTS"]):
            guid = str(r.get("RoleGuid") or "").lower()
            role = roles.get(guid) or guid
            ip = ip_from(r.get("Address"))
            acct = r.get("AuthenticatedUserName")
            days = {k: v for k, v in r.items() if re.match(r"^Day\d+$", k) and isinstance(v, int) and v > 0}
            emit_record("ual_client_access", f"{acct or '(anonymous)'} from {ip} via {role}: {r.get('TotalAccesses')} accesses",
                        timestamp=r.get("LastAccess"), user=acct, ip=ip if isinstance(ip, str) else None,
                        details={"findings": "", "role": role, "role_guid": guid, "first_seen": r.get("InsertDate"), "last_seen": r.get("LastAccess"),
                                 "total_accesses": r.get("TotalAccesses"), "tenant_id": r.get("TenantId"), "active_days": len(days),
                                 "daily_counts": dict(list(days.items())[:366]), "source_file": rel})
    if "DNS" in tabs:
        for r in rows(tabs["DNS"]):
            ip = ip_from(r.get("Address"))
            emit_record("ual_dns", f"{r.get('HostName')} = {ip}", timestamp=r.get("LastSeen"), ip=ip if isinstance(ip, str) else None,
                        details={"findings": "", "hostname": r.get("HostName"), "source_file": rel})
    if "ROLE_ACCESS" in tabs:
        for r in rows(tabs["ROLE_ACCESS"]):
            guid = str(r.get("RoleGuid") or "").lower()
            emit_record("ual_role_activity", f"{roles.get(guid) or guid} first {r.get('FirstSeen')} last {r.get('LastSeen')}", timestamp=r.get("LastSeen"),
                        details={"findings": "", "role": roles.get(guid) or guid, "role_guid": guid, "first_seen": r.get("FirstSeen"), "last_seen": r.get("LastSeen"), "source_file": rel})


def main():
    if len(sys.argv) < 4:
        emit_error("usage: win-ese-parse.py <file> <role> <relative path> [<SystemIdentity.mdb>]")
        return 1
    path, role, rel = sys.argv[1], sys.argv[2], sys.argv[3].replace("\\", "/")
    rel = re.sub(r"^(.*/)?WindowsArtifacts/", "", rel, flags=re.I)
    try:
        if role == "webcache_db":
            parse_webcache(path, rel)
        elif role == "ual_db":
            parse_ual(path, rel, sys.argv[4] if len(sys.argv) > 4 and sys.argv[4] else None)
        else:
            emit_error(f"unknown ESE artifact role: {role}")
            return 1
    except Exception as e:  # noqa: BLE001
        emit_error(f"{rel}: {type(e).__name__}: {e}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
