#!/usr/bin/env python3
"""
Reads disk images for the Evidence Store's disk explorer, using libyal (LGPL-3.0).

One request per run: the image is opened, one thing is done, JSON is printed, and the
process exits. Nothing is held open between requests, so a 4 TB image costs only the
reads the request needs, and a crash or hang in a library on a malformed image stays in
this process (the caller applies a timeout).

Usage: image-read.py < request.json   (or the JSON as the only argument, for testing)

Request:
  {"cmd": "info" | "list" | "stat" | "read" | "extract" | "extract_profile" | "hash",
   "image": {"format": "ewf" | "raw" | "vmdk" | "vhdi" | "qcow",
             "segments": [{"path": "/abs/file", "name": "disk.E01"}, ...]},
   "volume": "p1" | "p1.v0" | "whole",   (list, stat, read, extract)
   "path": "/Users/alice",               (list, stat, read, extract)
   "stream": "Zone.Identifier",          (read, extract: an NTFS alternate data stream)
   "offset": 0, "limit": 500, "filter": "", (list)
   "length": 65536,                      (read)
   "out": "/abs/dir", "maxFiles": 10000, "maxBytes": N   (extract)
   "rules": [...], "maxFileBytes": N                     (extract_profile: see cmd_extract_profile)
  }

Volumes: "p2" (a partition), "whole" (no partition table), "p2.v0" (an APFS volume in the
container on p2), "p2.s1" (shadow copy (VSS) store 1 of the NTFS volume on p2).

Output: one JSON object on stdout. "extract" and "hash" print JSON lines while they
work ({"progress": bytes} and, for extract, one {"file": ...} per file written), then the
final object. Errors: {"error": "message"} and exit code 2.

Paths inside a volume always use "/" here, whatever the file system.
"""
import base64
import datetime
import hashlib
import json
import re
import os
import stat as statmod
import struct
import sys
import uuid

MiB = 1024 * 1024


class Fail(Exception):
    pass


def emit(obj):
    sys.stdout.write(json.dumps(obj, default=str) + "\n")
    sys.stdout.flush()


# ── File-like views ──────────────────────────────────────────────────────────

class View:
    """A seekable, read-only file-like object, as the libyal open_file_object() calls want."""

    def __init__(self, size):
        self.size = size
        self.pos = 0

    def seek(self, offset, whence=0):
        self.pos = offset if whence == 0 else self.pos + offset if whence == 1 else self.size + offset
        return self.pos

    def tell(self):
        return self.pos

    def get_size(self):
        return self.size

    def read(self, n=-1):
        if n is None or n < 0 or n > self.size - self.pos:
            n = max(0, self.size - self.pos)
        if n == 0:
            return b""
        data = self.read_at(self.pos, n)
        self.pos += len(data)
        return data

    def read_at(self, offset, n):
        raise NotImplementedError

    def close(self):
        pass


class Concat(View):
    """Split raw (.001, .002, ...) as one disk."""

    def __init__(self, paths):
        self.files = []
        start = 0
        for p in paths:
            f = open(p, "rb")
            size = os.fstat(f.fileno()).st_size
            self.files.append((start, size, f))
            start += size
        super().__init__(start)

    def read_at(self, offset, n):
        out = []
        for start, size, f in self.files:
            if n <= 0:
                break
            if offset >= start + size or offset < start and offset + n <= start:
                continue
            rel = offset - start
            take = min(n, size - rel)
            f.seek(rel)
            chunk = f.read(take)
            out.append(chunk)
            offset += len(chunk)
            n -= len(chunk)
            if len(chunk) < take:
                break
        return b"".join(out)


class Handle(View):
    """A libyal image handle (pyewf, pyvmdk, pyvhdi, pyqcow)."""

    def __init__(self, handle, size):
        super().__init__(size)
        self.h = handle

    def read_at(self, offset, n):
        return self.h.read_buffer_at_offset(n, offset)


class Sub(View):
    """A byte range of another view: one partition."""

    def __init__(self, base, offset, size):
        super().__init__(size)
        self.base = base
        self.offset = offset

    def read_at(self, offset, n):
        return self.base.read_at(self.offset + offset, n)


FORMAT_NAMES = {"ewf": "an EWF (E01) image", "raw": "a raw image", "vmdk": "a VMDK image",
                "vhdi": "a VHD/VHDX image", "qcow": "a QCOW2 image"}


def open_image(image):
    try:
        return _open_image(image)
    except (Fail, ImportError):
        raise
    except (IOError, OSError) as e:
        if isinstance(e, PermissionError) or "ermission denied" in str(e) or "access denied" in str(e).lower():
            raise Fail("The Forensicator service user is not allowed to read this image file (permission denied).") from e
        what = FORMAT_NAMES.get(image.get("format"), "an image")
        hint = " A segment may be missing." if len(image.get("segments") or []) != 1 or image.get("format") == "ewf" else ""
        raise Fail(f"This could not be opened as {what}: it may be damaged, incomplete or another format.{hint}") from e


def _open_image(image):
    fmt = image.get("format")
    segs = image.get("segments") or []
    if not segs:
        raise Fail("No image files were given.")
    paths = [s["path"] for s in segs]
    info = {"format": fmt}

    if fmt == "raw":
        disk = Concat(paths)
    elif fmt == "ewf":
        import pyewf
        h = pyewf.handle()
        h.open(paths)
        disk = Handle(h, h.get_media_size())
        hashes = {k.lower(): v for k, v in (h.get_hash_values() or {}).items() if v}
        headers = {k: v for k, v in (h.get_header_values() or {}).items() if v}
        info["ewf"] = {
            "storedHashes": hashes,
            "headers": headers,
            "bytesPerSector": h.get_bytes_per_sector(),
            "segments": len(paths),
        }
    elif fmt == "vmdk":
        import pyvmdk
        h = pyvmdk.handle()
        by_name = {s["name"]: s["path"] for s in segs}
        h.open(segs[0]["path"])
        extents = []
        for i in range(h.get_number_of_extents()):
            name = os.path.basename(h.get_extent_descriptor(i).filename or "")
            target = by_name.get(name) or (segs[0]["path"] if name == segs[0]["name"] else None)
            if not target:
                raise Fail(f"This VMDK needs its extent file {name}, which is not next to it.")
            extents.append(open(target, "rb"))
        h.open_extent_data_files_as_file_objects(extents)
        if h.get_parent_filename():
            raise Fail("Differencing VMDK images (with a parent) are not supported yet.")
        disk = Handle(h, h.get_media_size())
    elif fmt == "vhdi":
        import pyvhdi
        h = pyvhdi.file()
        h.open(paths[0])
        if h.get_parent_identifier():
            raise Fail("Differencing VHD/VHDX images (with a parent) are not supported yet.")
        disk = Handle(h, h.get_media_size())
    elif fmt == "qcow":
        import pyqcow
        h = pyqcow.file()
        h.open(paths[0])
        if h.get_backing_filename():
            raise Fail("QCOW2 images with a backing file are not supported yet.")
        disk = Handle(h, h.get_media_size())
    else:
        raise Fail(f"Unknown image format: {fmt}")
    info["mediaSize"] = disk.size
    return disk, info


# ── Volumes and file systems ─────────────────────────────────────────────────

def sniff_fs(view):
    head = view.read_at(0, 4096)
    if len(head) < 1100:
        return None
    # Before FAT: a BitLocker boot sector imitates a FAT32 one.
    if head[3:11] == b"-FVE-FS-" or head[0:8] == b"-FVE-FS-":
        return "bitlocker"
    if head[3:11] == b"NTFS    ":
        return "ntfs"
    if head[3:11] == b"EXFAT   ":
        return "fat"
    if head[82:90] == b"FAT32   " or head[54:59] in (b"FAT12", b"FAT16") or head[54:62] == b"FAT     ":
        return "fat"
    if head[1080:1082] == b"\x53\xef":
        return "ext"
    if head[1024:1026] in (b"H+", b"HX"):
        return "hfs"
    if head[32:36] == b"NXSB":
        return "apfs"
    return None


GPT_TYPES = {
    "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7": "Microsoft basic data",
    "c12a7328-f81f-11d2-ba4b-00a0c93ec93b": "EFI system",
    "e3c9e316-0b5c-4db8-817d-f92df00215ae": "Microsoft reserved",
    "de94bba4-06d1-4d40-a16a-bfd50179d6ac": "Windows recovery",
    "0fc63daf-8483-4772-8e79-3d69d8477de4": "Linux file system",
    "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f": "Linux swap",
    "e6d6d379-f507-44c2-a23c-238f2a3df928": "Linux LVM",
    "48465300-0000-11aa-aa11-00306543ecac": "Apple HFS+",
    "7c3457ef-0000-11aa-aa11-00306543ecac": "Apple APFS",
    "21686148-6449-6e6f-744e-656564454649": "BIOS boot",
}
MBR_TYPES = {0x07: "NTFS / exFAT", 0x0B: "FAT32", 0x0C: "FAT32 (LBA)", 0x06: "FAT16", 0x0E: "FAT16 (LBA)",
             0x01: "FAT12", 0x83: "Linux", 0x82: "Linux swap", 0x8E: "Linux LVM", 0xAF: "Apple HFS+",
             0xEE: "GPT protective", 0x27: "Windows recovery", 0x05: "Extended", 0x0F: "Extended (LBA)"}


def volumes(disk):
    """[(id, offset, size, scheme, typeName)] — partitions, or the whole disk."""
    if sniff_fs(disk):
        return "none", [("whole", 0, disk.size, "none", None)]
    out = []
    head = disk.read_at(0, 8192)
    gpt = head[512:520] == b"EFI PART" or head[4096:4104] == b"EFI PART"
    if gpt:
        # Parsed here: pyvsgpt reports each partition's unique GUID as its type.
        ss = 512 if head[512:520] == b"EFI PART" else 4096
        hdr = disk.read_at(ss, 92)
        entries_lba, count, esize = struct.unpack_from("<QII", hdr, 72)
        count = min(count, 256)
        table = disk.read_at(entries_lba * ss, count * esize)
        for i in range(count):
            e = table[i * esize:(i + 1) * esize]
            if len(e) < 128 or e[:16] == b"\0" * 16:
                continue
            ptype = str(uuid.UUID(bytes_le=e[:16]))
            first, last = struct.unpack_from("<QQ", e, 32)
            name = e[56:128].decode("utf-16-le", "replace").split("\0")[0]
            label = GPT_TYPES.get(ptype, ptype)
            out.append((f"p{i + 1}", first * ss, (last - first + 1) * ss, "gpt", f"{label}: {name}" if name else label))
        return "gpt", out
    if head[510:512] == b"\x55\xaa":
        import pyvsmbr
        v = pyvsmbr.volume()
        v.open_file_object(disk)
        for i in range(v.get_number_of_partitions()):
            p = v.get_partition(i)
            t = p.get_type()
            out.append((f"p{i + 1}", p.get_volume_offset(), p.get_size(), "mbr", MBR_TYPES.get(t, f"type 0x{t:02x}")))
        return "mbr", out
    return "none", [("whole", 0, disk.size, "none", None)]


def open_fs(kind, view):
    if kind == "ntfs":
        import pyfsntfs
        fs = pyfsntfs.volume()
    elif kind == "ext":
        import pyfsext
        fs = pyfsext.volume()
    elif kind == "fat":
        import pyfsfat
        fs = pyfsfat.volume()
    elif kind == "hfs":
        import pyfshfs
        fs = pyfshfs.volume()
    elif kind == "apfs":
        import pyfsapfs
        fs = pyfsapfs.container()
    else:
        raise Fail("This volume's file system can't be read.")
    fs.open_file_object(view)
    return fs


def volume_label(kind, fs):
    for attr in ("get_name", "get_label"):
        if hasattr(fs, attr):
            try:
                v = getattr(fs, attr)()
                if v:
                    return v
            except Exception:
                pass
    return None


VOL_ID = re.compile(r"(whole|p\d{1,3})(?:\.([vsl])(\d{1,3}))?")
KEYS = {}  # BitLocker keys per partition id, from the request ({"p2": {"recoveryPassword": "…"}})


class Locked(Fail):
    pass


def bitlocker_view(view, vid):
    """The decrypted view of a BitLocker partition, using this request's key for it."""
    import pybde
    k = KEYS.get(vid) or {}
    if not k:
        raise Locked("This volume is BitLocker-encrypted: unlock it with its recovery password or password first.")
    v = pybde.volume()
    if k.get("recoveryPassword"):
        v.set_recovery_password(k["recoveryPassword"])
    if k.get("password"):
        v.set_password(k["password"])
    try:
        v.open_file_object(view)
        if v.is_locked():
            v.unlock()
    except Exception:
        pass
    if v.is_locked():
        raise Locked("The BitLocker key did not unlock this volume.")
    return Handle(v, v.get_size())


def bitlocker_info(view):
    """What a locked BitLocker volume tells about itself (no key needed)."""
    out = {"locked": True}
    try:
        import pybde
        v = pybde.volume()
        v.open_file_object(view)
        out["encryption"] = {0x8000: "AES-128 with diffuser", 0x8001: "AES-256 with diffuser", 0x8002: "AES-128", 0x8003: "AES-256", 0x8004: "AES-XTS-128", 0x8005: "AES-XTS-256"}.get(v.get_encryption_method(), str(v.get_encryption_method()))
        out["description"] = v.get_description()
        out["protectors"] = []
        for i in range(v.get_number_of_key_protectors()):
            kp = v.get_key_protector(i)
            t = kp.get_type()
            out["protectors"].append({0x0000: "clear key", 0x0100: "TPM", 0x0200: "startup key", 0x0500: "TPM and PIN", 0x0800: "recovery password", 0x2000: "password"}.get(t, f"type 0x{t:04x}"))
    except Exception:
        pass
    return out


def lvm_volumes(view):
    import pyvslvm
    h = pyvslvm.handle()
    h.open_file_object(view)
    h.open_physical_volume_files_as_file_objects([view])
    vg = h.get_volume_group()
    return vg, [vg.get_logical_volume(i) for i in range(vg.get_number_of_logical_volumes())]


def is_lvm(view):
    head = view.read_at(0, 2048)
    return head[512:520] == b"LABELONE" or head[0:8] == b"LABELONE"


def os_of(kind, fs):
    """windows | linux | macos when the volume holds an installation (or a macOS Data volume)."""
    def has(*parts):
        sep = "\\" if kind in ("ntfs", "fat") else "/"
        try:
            return fs.get_file_entry_by_path(sep + sep.join(parts)) is not None
        except Exception:
            return False
    if kind == "ntfs" and has("Windows", "System32", "config", "SYSTEM"):
        return "windows"
    if kind == "ext" and has("etc", "passwd"):
        return "linux"
    if kind in ("hfs", "apfs") and has("Users") and (has("private", "var") or has("Library")):
        return "macos"
    return None


def describe_fs(kind, view, vid, entry):
    """Fills entry with what the file system on view holds."""
    entry["fs"] = kind
    if kind in ("ntfs", "ext", "fat", "hfs"):
        try:
            fs = open_fs(kind, view)
            entry["label"] = volume_label(kind, fs)
            entry["os"] = os_of(kind, fs)
            if kind == "ntfs":
                entry["windows"] = entry["os"] == "windows"
                entry["shadowCopies"] = shadow_copies(view, vid)
            if kind == "fat" and hasattr(fs, "get_file_system_format"):
                entry["fsDetail"] = {1: "exFAT", 2: "FAT12", 3: "FAT16", 4: "FAT32"}.get(fs.get_file_system_format())
            entry["readable"] = True
        except Exception as e:
            entry["error"] = str(e).splitlines()[0][:300]
    elif kind == "apfs":
        try:
            c = open_fs("apfs", view)
            entry["apfsVolumes"] = []
            for i in range(c.get_number_of_volumes()):
                av = c.get_volume(i)
                locked = bool(av.is_locked())
                entry["apfsVolumes"].append({"id": f"{vid}.v{i}", "name": av.get_name(), "locked": locked, "os": None if locked else os_of("apfs", av)})
            entry["readable"] = True
        except Exception as e:
            entry["error"] = str(e).splitlines()[0][:300]
    elif kind is None and is_lvm(view):
        entry["fs"] = "lvm"
        try:
            vg, lvs = lvm_volumes(view)
            entry["label"] = vg.get_name()
            entry["logicalVolumes"] = []
            for i, lv in enumerate(lvs):
                lview = Handle(lv, lv.get_size())
                sub = {"id": f"{vid}.l{i}", "name": lv.get_name(), "size": lv.get_size(), "label": None, "readable": False}
                describe_fs(sniff_fs(lview), lview, f"{vid}.l{i}", sub)
                entry["logicalVolumes"].append(sub)
            entry["readable"] = True
        except ImportError:
            entry["error"] = "LVM support (libvslvm) is not installed on the server."
        except Exception as e:
            entry["error"] = str(e).splitlines()[0][:300]


def describe(disk):
    scheme, vols = volumes(disk)
    result = []
    for vid, off, size, sch, tname in vols:
        view = Sub(disk, off, size)
        kind = sniff_fs(view)
        entry = {"id": vid, "offset": off, "size": size, "scheme": sch, "type": tname, "fs": kind, "label": None, "readable": False}
        if kind == "bitlocker":
            entry["bitlocker"] = bitlocker_info(view)
            try:
                view = bitlocker_view(view, vid)
                entry["bitlocker"]["locked"] = False
                kind = sniff_fs(view)
            except Locked as e:
                entry["error"] = str(e)
                result.append(entry)
                continue
        describe_fs(kind, view, vid, entry)
        result.append(entry)
    return scheme, result


def has_windows(fs):
    try:
        return fs.get_file_entry_by_path("\\Windows\\System32\\config\\SYSTEM") is not None
    except Exception:
        return False


def shadow_copies(view, vid):
    """Volume shadow copies (VSS) of an NTFS volume, oldest first."""
    try:
        import pyvshadow
    except ImportError:
        return []
    try:
        vss = pyvshadow.volume()
        vss.open_file_object(view)
    except Exception:
        return []
    out = []
    for i in range(vss.get_number_of_stores()):
        st = vss.get_store(i)
        created = st.get_creation_time()
        out.append({"id": f"{vid}.s{i}", "index": i, "created": created.isoformat() + "Z" if created else None,
                    "identifier": str(st.get_identifier() or ""), "size": st.get_volume_size()})
    return out


def open_volume(disk, vol_id):
    """(kind, fs) for a volume id: "p2", "whole", or below a partition: an APFS volume
    "p2.v0", a shadow copy "p2.s1", an LVM logical volume "p3.l0". A BitLocker partition is
    decrypted with this request's key for it."""
    m = VOL_ID.fullmatch(vol_id or "")
    if not m:
        raise Fail(f"Invalid volume {vol_id}.")
    base, sub, idx = m.group(1), m.group(2), int(m.group(3)) if m.group(3) else None
    _, vols = volumes(disk)
    match = [v for v in vols if v[0] == base]
    if not match:
        raise Fail(f"No volume {vol_id} in this image.")
    _, off, size, _, _ = match[0]
    view = Sub(disk, off, size)
    if sniff_fs(view) == "bitlocker":
        view = bitlocker_view(view, base)
    if sub == "s":
        import pyvshadow
        vss = pyvshadow.volume()
        vss.open_file_object(view)
        if idx >= vss.get_number_of_stores():
            raise Fail(f"No shadow copy {idx} on {base}.")
        st = vss.get_store(idx)
        view = Handle(st, st.get_volume_size())
    elif sub == "l":
        _, lvs = lvm_volumes(view)
        if idx >= len(lvs):
            raise Fail(f"No logical volume {idx} on {base}.")
        view = Handle(lvs[idx], lvs[idx].get_size())
    kind = sniff_fs(view)
    if kind is None:
        raise Fail("No file system this reader knows was found on this volume.")
    fs = open_fs(kind, view)
    global FAT_VIEW, FAT_IS_EXFAT
    if kind == "fat":
        FAT_VIEW, FAT_IS_EXFAT = view, fs.get_file_system_format() == 1
    if kind == "apfs":
        if sub != "v":
            raise Fail("Choose one of the APFS container's volumes.")
        av = fs.get_volume(idx)
        if av.is_locked():
            raise Fail("This APFS volume is encrypted. Unlocking APFS is not supported yet.")
        return "apfs", av
    return kind, fs


# ── Entries ──────────────────────────────────────────────────────────────────

def norm(path):
    parts = [p for p in (path or "/").split("/") if p not in ("", ".")]
    if ".." in parts:
        raise Fail("Paths can't contain '..'.")
    return parts


def get_entry(kind, fs, path):
    parts = norm(path)
    if not parts:
        return fs.get_root_directory()
    sep = "\\" if kind in ("ntfs", "fat") else "/"
    entry = fs.get_file_entry_by_path(sep + sep.join(parts))
    if entry is None:
        raise Fail(f"Not found: /{'/'.join(parts)}")
    return entry


def iso(entry, attr):
    try:
        v = getattr(entry, attr)
    except Exception:
        return None
    if v is None or v.year <= 1970 and v == datetime.datetime(1970, 1, 1):
        return None
    return v.isoformat() + "Z"


# libfsfat converts FAT dates a month late (seen with 20260826), so FAT times are decoded
# here from the directory entry, which get_identifier() locates in the volume.
FAT_VIEW, FAT_IS_EXFAT = None, False


def dos_time(date, time, centis=0, utc_byte=None):
    year, month, day = (date >> 9) + 1980, (date >> 5) & 15, date & 31
    if not (1 <= month <= 12 and 1 <= day <= 31):
        return None
    try:
        t = datetime.datetime(year, month, day, time >> 11, (time >> 5) & 63, min(59, (time & 31) * 2))
    except ValueError:
        return None
    t += datetime.timedelta(milliseconds=centis * 10)
    if utc_byte is not None and utc_byte & 0x80:
        minutes = ((utc_byte & 0x7F) - (0x80 if utc_byte & 0x40 else 0)) * 15
        return (t - datetime.timedelta(minutes=minutes)).isoformat() + "Z"
    return t.isoformat()  # local time of the machine that wrote it; no zone recorded


def fat_times(e):
    try:
        ident = e.get_identifier()
    except Exception:
        return None
    if not ident or FAT_VIEW is None:
        return None
    raw = FAT_VIEW.read_at(ident, 32)
    if len(raw) < 32:
        return None
    if FAT_IS_EXFAT:
        if raw[0] != 0x85:
            return None
        c, m, a = (struct.unpack_from("<HH", raw, o) for o in (8, 12, 16))
        return {"created": dos_time(c[1], c[0], raw[20], raw[22]), "modified": dos_time(m[1], m[0], raw[21], raw[23]),
                "accessed": dos_time(a[1], a[0], 0, raw[24]), "local": not (raw[23] & 0x80)}
    ct, cd, ad, mt, md = struct.unpack_from("<HHH", raw, 14) + struct.unpack_from("<HH", raw, 22)
    return {"created": dos_time(cd, ct, raw[13]), "modified": dos_time(md, mt), "accessed": dos_time(ad, 0), "local": True}


def is_dir(kind, e):
    if kind == "ntfs":
        return bool(e.has_directory_entries_index())
    if kind == "fat":
        flags = e.get_file_attribute_flags()
        return flags is None or bool(flags & 0x10)  # the root directory has no flags
    mode = getattr(e, "file_mode", None)
    return mode is not None and statmod.S_ISDIR(mode)


def is_link(kind, e):
    if kind in ("ext", "hfs", "apfs"):
        mode = getattr(e, "file_mode", None)
        return mode is not None and statmod.S_ISLNK(mode)
    return False


def fn_attr(e):
    """(name, parent record) from an NTFS entry's $FILE_NAME attributes, preferring the
    long name to the 8.3 one. Unused (deleted) records only have their name here."""
    best = None
    try:
        for i in range(e.get_number_of_attributes()):
            a = e.get_attribute(i)
            if type(a).__name__ != "file_name_attribute":
                continue
            cand = (a.get_name(), a.get_parent_file_reference() & 0xFFFFFFFFFFFF, a.get_name_space())
            if best is None or (best[2] == 2 and cand[2] != 2):
                best = cand
    except Exception:
        return None
    return (best[0], best[1]) if best else None


def ntfs_name(e):
    n = e.get_name()
    if n:
        return n
    fn = fn_attr(e)
    return fn[0] if fn else ""


def summary(kind, e):
    d = is_dir(kind, e)
    out = {
        "name": (ntfs_name(e) if kind == "ntfs" else e.get_name()) or "",
        "type": "dir" if d else "link" if is_link(kind, e) else "file",
        "size": 0 if d else (e.get_size() or 0),
        "modified": iso(e, "modification_time"),
        "created": iso(e, "creation_time"),
        "accessed": iso(e, "access_time"),
    }
    if kind == "fat":
        t = fat_times(e)
        if t:
            out.update(created=t["created"], modified=t["modified"], accessed=t["accessed"])
            out["localTime"] = t["local"]
    if kind == "ntfs":
        out["changed"] = iso(e, "entry_modification_time")
        out["ads"] = e.get_number_of_alternate_data_streams()
    elif kind in ("ext", "apfs"):
        out["changed"] = iso(e, "inode_change_time")
    elif kind == "hfs":
        out["changed"] = iso(e, "entry_modification_time")
    return out


def details(kind, e):
    out = summary(kind, e)
    if kind == "ntfs":
        ref = e.get_file_reference()
        out["ntfs"] = {
            "mftEntry": ref & 0xFFFFFFFFFFFF,
            "sequence": ref >> 48,
            "allocated": bool(e.is_allocated()),
            "attributeFlags": e.get_file_attribute_flags(),
            "streams": [{"name": s.get_name(), "size": s.get_size()} for s in
                        (e.get_alternate_data_stream(i) for i in range(e.get_number_of_alternate_data_streams()))],
            "fileNameTimes": [],
        }
        for i in range(e.get_number_of_attributes()):
            a = e.get_attribute(i)
            if type(a).__name__ == "file_name_attribute":
                out["ntfs"]["fileNameTimes"].append({
                    "name": a.get_name(), "namespace": a.get_name_space(),
                    "created": iso(a, "creation_time"), "modified": iso(a, "modification_time"),
                    "accessed": iso(a, "access_time"), "changed": iso(a, "entry_modification_time"),
                })
    elif kind in ("ext", "hfs", "apfs"):
        info = {}
        for key, attr in (("mode", "file_mode"), ("uid", "owner_identifier"), ("gid", "group_identifier"),
                          ("links", "number_of_links"), ("inode", "inode_number"), ("id", "identifier")):
            try:
                v = getattr(e, attr)
                if v is not None:
                    info[key] = v
            except Exception:
                pass
        if "mode" in info:
            info["modeText"] = statmod.filemode(info["mode"])
        if is_link(kind, e):
            try:
                info["linkTarget"] = e.get_symbolic_link_target()
            except Exception:
                pass
        if kind == "ext":
            info["deleted"] = iso(e, "deletion_time")
        if kind == "hfs":
            info["added"] = iso(e, "added_time")
            info["backup"] = iso(e, "backup_time")
        out[kind] = info
    elif kind == "fat":
        out["fat"] = {"attributeFlags": e.get_file_attribute_flags()}
    return out


def stream_of(kind, e, name):
    if not name:
        return e
    if kind != "ntfs":
        raise Fail("Only NTFS has alternate data streams.")
    s = e.get_alternate_data_stream_by_name(name)
    if s is None:
        raise Fail(f"No stream named {name}.")
    return s


def entry_for(kind, fs, req):
    """The entry a request names: by path, or on NTFS by MFT record ("mft"), which is how
    deleted files are reached."""
    if req.get("mft") is not None:
        if kind != "ntfs":
            raise Fail("MFT records exist only on NTFS.")
        try:
            return fs.get_file_entry(int(req["mft"]))
        except Exception:
            raise Fail(f"No MFT record {req['mft']}.")
    return get_entry(kind, fs, req.get("path"))


def record_path(fs, idx, cache, depth=0):
    """Folder path of an MFT record, rebuilt from $FILE_NAME parent references."""
    if idx == 5:
        return ""
    if idx in cache:
        return cache[idx]
    if depth > 64:
        return "/…"
    try:
        fn = fn_attr(fs.get_file_entry(idx))
    except Exception:
        fn = None
    p = f"{record_path(fs, fn[1], cache, depth + 1)}/{fn[0]}" if fn else f"/<record {idx}>"
    cache[idx] = p
    return p


def cmd_deleted(kind, fs, req):
    """Scans MFT records [offset, offset + scan) for unused records that still have a name:
    deleted files and folders. Their data may since have been overwritten."""
    if kind != "ntfs":
        raise Fail("Deleted files can be listed on NTFS volumes.")
    total = fs.get_number_of_file_entries()
    start = max(0, int(req.get("offset") or 0))
    end = min(total, start + max(1, min(int(req.get("scan") or 20000), 200000)))
    cache, out = {}, []
    for i in range(max(start, 16), end):  # records 0-15 are NTFS's own
        try:
            e = fs.get_file_entry(i)
            if e.is_allocated():
                continue
            fn = fn_attr(e)
        except Exception:
            continue
        if not fn or not fn[0]:
            continue
        row = summary(kind, e)
        row["name"] = fn[0]
        row["mft"] = i
        row["folder"] = record_path(fs, fn[1], cache) or "/"
        try:
            row["parentAllocated"] = bool(fs.get_file_entry(fn[1]).is_allocated())
        except Exception:
            row["parentAllocated"] = False
        out.append(row)
    return {"total": total, "offset": start, "next": end, "entries": out}


def cmd_list(kind, fs, req):
    e = get_entry(kind, fs, req.get("path"))
    if not is_dir(kind, e):
        raise Fail("Not a folder.")
    total = e.get_number_of_sub_file_entries()
    offset = max(0, int(req.get("offset") or 0))
    limit = max(1, min(2000, int(req.get("limit") or 500)))
    flt = (req.get("filter") or "").lower()
    # Folders of up to 20,000 entries are read whole and sorted (folders first, then name);
    # bigger ones are paged in the file system's own order, which for NTFS is by name.
    if total <= 20000 or flt:
        rows = []
        for i in range(total):
            sub = e.get_sub_file_entry(i)
            name = sub.get_name() or ""
            if flt and flt not in name.lower():
                continue
            rows.append(summary(kind, sub))
        rows.sort(key=lambda r: (r["type"] != "dir", r["name"].lower()))
        return {"total": len(rows), "entries": rows[offset:offset + limit], "sorted": True}
    rows = [summary(kind, e.get_sub_file_entry(i)) for i in range(offset, min(total, offset + limit))]
    return {"total": total, "entries": rows, "sorted": False}


def cmd_read(kind, fs, req):
    e = entry_for(kind, fs, req)
    if is_dir(kind, e) and not req.get("stream"):
        raise Fail("That is a folder.")
    s = stream_of(kind, e, req.get("stream"))
    size = s.get_size() or 0
    length = max(0, min(int(req.get("length") or 65536), 1024 * 1024))
    off = max(0, int(req.get("offset") or 0))
    data = s.read_buffer_at_offset(min(length, max(0, size - off)), off) if off < size else b""
    return {"size": size, "offset": off, "data": base64.b64encode(data).decode()}


def copy_out(src, size, dest):
    """Copies a file entry or stream to dest, hashing as it goes. Returns the hashes."""
    h256, h1, h5 = hashlib.sha256(), hashlib.sha1(), hashlib.md5()
    done = 0
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
    try:
        with os.fdopen(fd, "wb") as out:
            while done < size:
                chunk = src.read_buffer_at_offset(min(4 * MiB, size - done), done)
                if not chunk:
                    raise Fail(f"Read stopped at {done} of {size} bytes.")
                out.write(chunk)
                h256.update(chunk)
                h1.update(chunk)
                h5.update(chunk)
                done += len(chunk)
    except BaseException:
        try:
            os.unlink(dest)
        except OSError:
            pass
        raise
    return {"size": size, "sha256": h256.hexdigest(), "sha1": h1.hexdigest(), "md5": h5.hexdigest()}


def cmd_extract(kind, fs, req):
    out_dir = req["out"]
    max_files = int(req.get("maxFiles") or 10000)
    max_bytes = int(req.get("maxBytes") or 0)
    root = entry_for(kind, fs, req)
    stream = req.get("stream")
    if stream or not is_dir(kind, root):
        s = stream_of(kind, root, stream)
        size = s.get_size() or 0
        if max_bytes and size > max_bytes:
            raise Fail(f"The file is {size} bytes; the limit is {max_bytes}.")
        r = copy_out(s, size, os.path.join(out_dir, "0.bin"))
        emit({"file": {"rel": "", "tmp": "0.bin", **r}})
        return {"files": 1, "bytes": size}

    # A folder: first walk it (sizes only) to enforce the limits before writing anything.
    plan, skipped = [], 0
    stack = [("", root)]
    total = 0
    while stack:
        rel, d = stack.pop()
        for i in range(d.get_number_of_sub_file_entries()):
            sub = d.get_sub_file_entry(i)
            name = sub.get_name() or ""
            if not name or name in (".", "..") or (kind == "ntfs" and not rel and name.startswith("$")):
                continue
            child = f"{rel}/{name}" if rel else name
            if is_dir(kind, sub):
                stack.append((child, sub))
            elif is_link(kind, sub):
                skipped += 1
            else:
                size = sub.get_size() or 0
                plan.append((child, sub, size))
                total += size
                if len(plan) > max_files:
                    raise Fail(f"The folder has more than {max_files} files.")
                if max_bytes and total > max_bytes:
                    raise Fail(f"The folder holds more than {max_bytes} bytes.")
    emit({"plan": {"files": len(plan), "bytes": total, "skippedLinks": skipped}})
    written = 0
    for n, (rel, sub, size) in enumerate(plan):
        tmp = f"{n}.bin"
        r = copy_out(sub, size, os.path.join(out_dir, tmp))
        written += size
        emit({"file": {"rel": rel, "tmp": tmp, **r}})
        emit({"progress": written})
    return {"files": len(plan), "bytes": total, "skippedLinks": skipped}


LITERAL = re.compile(r"(?:[\w \-]|\\[.$])+")


class Walker:
    """Matches profile rules against a file system. A rule's "src" is "/"-separated; each
    segment is a regular expression matched case-insensitively against one name (named
    groups become placeholders in "dest"), or "**" for every file below (its path is
    {rest}). Plain-name segments are looked up directly instead of listing the folder."""

    def __init__(self, kind, fs):
        self.kind, self.fs = kind, fs
        self.sep = "\\" if kind in ("ntfs", "fat") else "/"
        self.children_cache = {}

    def children(self, entry, path):
        key = "/".join(path).lower()
        if key not in self.children_cache:
            out = []
            for i in range(entry.get_number_of_sub_file_entries()):
                try:
                    c = entry.get_sub_file_entry(i)
                    out.append((c.get_name() or "", c))
                except Exception:
                    continue
            self.children_cache[key] = out
        return self.children_cache[key]

    def lookup(self, path):
        try:
            return self.fs.get_file_entry_by_path(self.sep + self.sep.join(path))
        except Exception:
            return None

    def match(self, rule):
        segs = rule["src"].split("/")  # so a segment's pattern can't use "/" (names never contain it)
        name_re = re.compile(rule["name"], re.I) if rule.get("name") else None
        found = []

        def rec(entry, i, groups, path):
            if i == len(segs):
                return
            seg = segs[i]
            last = i == len(segs) - 1
            if seg == "**":
                stack = [(entry, [])]
                while stack:
                    e, rel = stack.pop()
                    for name, c in self.children(e, path + rel):
                        if name in (".", ".."):
                            continue
                        if is_dir(self.kind, c):
                            stack.append((c, rel + [name]))
                        elif not is_link(self.kind, c) and (not name_re or name_re.fullmatch(name)):
                            found.append((c, {**groups, "rest": "/".join(rel + [name])}, path + rel + [name]))
                return
            candidates = []
            if LITERAL.fullmatch(seg):
                name = seg.replace("\\", "")
                c = self.lookup(path + [name])
                if c is not None:
                    candidates = [(c.get_name() or name, c)]
            if not candidates:
                rx = re.compile(seg, re.I)
                candidates = [(n, c) for n, c in self.children(entry, path) if rx.fullmatch(n)]
                for n, c in candidates:
                    m = rx.fullmatch(n)
                    g = {**groups, **{k: v for k, v in m.groupdict().items() if v is not None}}
                    self._step(c, n, g, path, last, rec, i, found, name_re)
                return
            for n, c in candidates:
                self._step(c, n, groups, path, last, rec, i, found, name_re)

        rec(self.fs.get_root_directory(), 0, {}, [])
        return found

    def _step(self, c, n, g, path, last, rec, i, found, name_re):
        if last:
            if not is_dir(self.kind, c) and not is_link(self.kind, c) and (not name_re or name_re.fullmatch(n)):
                found.append((c, g, path + [n]))
        elif is_dir(self.kind, c):
            rec(c, i + 1, g, path + [n])


def allocated_ranges(stream, size):
    """(offset, length) of the parts of an NTFS stream that are stored, skipping sparse runs:
    the USN journal is mostly sparse (gigabytes of zeros before its live records)."""
    ranges, pos = [], 0
    for i in range(stream.get_number_of_extents()):
        _, length, flags = stream.get_extent(i)
        if not flags & 0x1:  # LIBFSNTFS_EXTENT_FLAG_IS_SPARSE
            ranges.append((pos, min(length, max(0, size - pos))))
        pos += length
    return [r for r in ranges if r[1] > 0]


def copy_ranges(src, ranges, dest):
    h256, h1, h5 = hashlib.sha256(), hashlib.sha1(), hashlib.md5()
    total = 0
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
    try:
        with os.fdopen(fd, "wb") as out:
            for off, length in ranges:
                done = 0
                while done < length:
                    chunk = src.read_buffer_at_offset(min(4 * MiB, length - done), off + done)
                    if not chunk:
                        raise Fail(f"Read stopped at {off + done}.")
                    out.write(chunk); h256.update(chunk); h1.update(chunk); h5.update(chunk)
                    done += len(chunk)
                total += done
    except BaseException:
        try:
            os.unlink(dest)
        except OSError:
            pass
        raise
    return {"size": total, "sha256": h256.hexdigest(), "sha1": h1.hexdigest(), "md5": h5.hexdigest()}


def cmd_extract_profile(kind, fs, req):
    """Copies what a profile's rules match into req["out"]: plans first (sizes and limits),
    then writes 0.bin, 1.bin, … and emits one {"file": {...}} per file with its destination
    ("rel"), its path in the volume ("src") and hashes."""
    out_dir = req["out"]
    max_file = int(req.get("maxFileBytes") or 0)
    max_bytes = int(req.get("maxBytes") or 0)
    max_files = int(req.get("maxFiles") or 50000)
    walker = Walker(kind, fs)
    plan, skipped, seen, by_label = [], [], set(), {}
    for rule in req.get("rules") or []:
        try:
            matches = walker.match(rule)
        except Exception as e:
            skipped.append({"rule": rule.get("label"), "reason": f"could not search: {str(e).splitlines()[0][:200]}"})
            continue
        for entry, groups, path in matches:
            try:
                dest = rule["dest"].format(**groups)
            except KeyError:
                continue
            if dest.lower() in seen or ".." in dest.split("/"):
                continue
            src = "/" + "/".join(path) + (f":{rule['stream']}" if rule.get("stream") else "")
            obj = entry
            if rule.get("stream"):
                obj = entry.get_alternate_data_stream_by_name(rule["stream"]) if kind == "ntfs" else None
                if obj is None:
                    continue
            size = obj.get_size() or 0
            ranges = allocated_ranges(obj, size) if rule.get("nonsparse") else [(0, size)] if size else []
            stored = sum(r[1] for r in ranges)
            if stored < int(rule.get("minBytes") or 0) or (stored == 0 and not rule.get("keepEmpty")):
                continue
            if max_file and stored > max_file:
                skipped.append({"rule": rule.get("label"), "src": src, "reason": f"{stored} bytes, over the per-file limit"})
                continue
            seen.add(dest.lower())
            plan.append((dest, src, obj, ranges, stored, rule.get("label")))
            by_label[rule.get("label")] = by_label.get(rule.get("label"), 0) + 1
    total = sum(p[4] for p in plan)
    if len(plan) > max_files:
        raise Fail(f"The profile matched {len(plan)} files; the limit is {max_files}.")
    if max_bytes and total > max_bytes:
        raise Fail(f"The profile matched {total} bytes; the limit is {max_bytes}.")
    emit({"plan": {"files": len(plan), "bytes": total, "byLabel": by_label, "skipped": skipped[:200]}})
    written = 0
    for n, (dest, src, obj, ranges, stored, label) in enumerate(plan):
        tmp = f"{n}.bin"
        try:
            r = copy_ranges(obj, ranges, os.path.join(out_dir, tmp))
        except Exception as e:
            emit({"skippedFile": {"src": src, "reason": str(e).splitlines()[0][:200] if str(e) else type(e).__name__}})
            continue
        written += stored
        emit({"file": {"rel": dest, "src": src, "tmp": tmp, "label": label, **r}})
        emit({"progress": written})
    return {"files": len(plan), "bytes": total}


def cmd_hash(disk, info):
    h5, h1, h256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    done, last = 0, 0
    while done < disk.size:
        chunk = disk.read_at(done, min(8 * MiB, disk.size - done))
        if not chunk:
            raise Fail(f"Read stopped at {done} of {disk.size} bytes.")
        h5.update(chunk)
        h1.update(chunk)
        h256.update(chunk)
        done += len(chunk)
        if done - last >= 256 * MiB:
            emit({"progress": done})
            last = done
    return {"bytes": done, "md5": h5.hexdigest(), "sha1": h1.hexdigest(), "sha256": h256.hexdigest(),
            "stored": (info.get("ewf") or {}).get("storedHashes", {})}


def main():
    try:
        # The request arrives on stdin (it can hold BitLocker keys, which must not show in ps).
        req = json.loads(sys.argv[1]) if len(sys.argv) > 1 else json.load(sys.stdin)
        KEYS.update((req.get("image") or {}).get("keys") or {})
        disk, info = open_image(req.get("image") or {})
        cmd = req.get("cmd")
        if cmd == "info":
            scheme, vols = describe(disk)
            info["partitionScheme"] = scheme
            info["volumes"] = vols
            emit(info)
        elif cmd == "hash":
            emit(cmd_hash(disk, info))
        elif cmd in ("list", "stat", "read", "extract", "extract_profile", "deleted"):
            kind, fs = open_volume(disk, req.get("volume") or "whole")
            if cmd == "list":
                emit({"fs": kind, **cmd_list(kind, fs, req)})
            elif cmd == "stat":
                emit({"fs": kind, "entry": details(kind, entry_for(kind, fs, req))})
            elif cmd == "read":
                emit(cmd_read(kind, fs, req))
            elif cmd == "deleted":
                emit({"fs": kind, **cmd_deleted(kind, fs, req)})
            elif cmd == "extract_profile":
                emit({"done": cmd_extract_profile(kind, fs, req)})
            else:
                emit({"done": cmd_extract(kind, fs, req)})
        else:
            raise Fail(f"Unknown command {cmd}")
    except Fail as e:
        emit({"error": str(e)})
        sys.exit(2)
    except ImportError as e:
        emit({"error": f"The library for this format is not installed on the server ({e.name}). Re-run the update, or deploy/install-winartifacts-deps.sh."})
        sys.exit(2)
    except (IOError, OSError) as e:
        emit({"error": str(e).splitlines()[0][:500] if str(e) else type(e).__name__})
        sys.exit(2)


if __name__ == "__main__":
    main()
