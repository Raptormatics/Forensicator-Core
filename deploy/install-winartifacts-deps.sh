#!/usr/bin/env bash
#
# Installs the system-level tools Windows Artifact Analysis needs:
# python3-libscca (Prefetch — src/lib/windows-artifacts/prefetch-parse.py),
# libfsntfs/pyfsntfs ($MFT — mft-parse.py), libesedb/pyesedb (SRUDB.dat —
# srum-parse.py, and now also Windows.edb — search-parse.py), and a Python
# venv with regipy[full]/LnkParse3/olefile/bits_parser/minidump (registry
# hives, LNK, Jump Lists, Shellbags, $UsnJrnl:$J, BITS queue files, and
# WER crash dumps). bits_parser and minidump are both pure-Python/MIT, no
# C build needed — same venv as everything else here, not the system
# python3.
#
# Unlike deploy/install-system-deps.sh (PCAP/RAM Analysis's equivalent),
# which ships from the Enterprise overlay because those are overlay
# features, this lives in Core because Windows Artifact Analysis is a
# Core feature — so it has to run on every plain Core update too, not
# only when an overlay is applied. Called from:
#   - deploy/provision.sh, for a fresh image/first boot.
#   - deploy/forensicator-update.sh's do_install(), on every Core update,
#     so an already-deployed instance picks up these deps the first time
#     it updates to a Core version that introduced them. provision.sh
#     itself never runs again after first boot — without this call from
#     the update path too, every already-deployed instance (overlay or
#     not) would silently keep failing every Prefetch/registry/LNK/Jump
#     List/Shellbag upload forever after updating in place, since nothing
#     else ever installs these.
#
# Idempotent — safe to call on every provision/update.
#
# Usage (as root):
#   APP_DIR=/opt/forensicator SERVICE_USER=forensicator ./install-winartifacts-deps.sh

set -euo pipefail

APP_DIR="${APP_DIR:?Set APP_DIR to the application directory}"
SERVICE_USER="${SERVICE_USER:-forensicator}"

# Not a Windows Artifact Analysis dependency — here because this script is
# the one part of a Core update that runs from the NEW release, so an
# instance whose installed updater predates ensure-node.sh still gets its
# Node.js security upgrade on the next update (see ensure-node.sh).
bash "${APP_DIR}/deploy/ensure-node.sh" --warn-only

# Debian/Ubuntu's packaged python3-libscca is a single frozen snapshot
# (20200717 as of writing) that distros never update — libyal libraries
# aren't security-sensitive enough to get backports. libscca didn't add
# Prefetch format version 31 (Windows 11 — confirmed directly against
# libyal's own format spec and the "Worked on format version 31 support"
# commit, 2024-11-18) until years after that snapshot, so the distro
# package can NEVER read a Windows 11 Prefetch file — every single one
# fails with "unsupported format version", not an occasional edge case.
# Built from source instead, pinned to a specific known-good release
# (sha256-verified) rather than tracking upstream's latest unpredictably.
LIBSCCA_VERSION="20260527"
LIBSCCA_URL="https://github.com/libyal/libscca/releases/download/${LIBSCCA_VERSION}/libscca-alpha-${LIBSCCA_VERSION}.tar.gz"
LIBSCCA_SHA256="5fa8a3ab602b4431e75e61f4d21ebd46174c524a79173f8c0eadca24cddbdc16"

installed_pyscca_version="$(python3 -c "import pyscca; print(pyscca.get_version())" 2>/dev/null || echo 0)"
if [[ "$installed_pyscca_version" < "$LIBSCCA_VERSION" ]]; then
  echo "==> Building libscca ${LIBSCCA_VERSION} from source (Windows Artifact Analysis Prefetch dependency — installed pyscca is ${installed_pyscca_version}, too old for Windows 11 Prefetch files)"
  DEBIAN_FRONTEND=noninteractive apt-get update -y
  DEBIAN_FRONTEND=noninteractive apt-get install -y build-essential pkg-config python3-dev python3-setuptools

  # Remove the distro package first — apt and `make install` both target
  # system-wide dist-packages paths, and leaving both in place makes
  # which one `import pyscca` actually resolves an unforced, fragile
  # guess rather than a guaranteed outcome.
  if dpkg -s python3-libscca >/dev/null 2>&1; then
    apt-get purge -y python3-libscca libscca1t64 libscca1 2>/dev/null || apt-get purge -y python3-libscca
  fi

  libscca_build_dir="$(mktemp -d)"
  trap 'rm -rf "$libscca_build_dir"' EXIT
  curl -fsSL -o "${libscca_build_dir}/libscca.tar.gz" "$LIBSCCA_URL"
  echo "${LIBSCCA_SHA256}  ${libscca_build_dir}/libscca.tar.gz" | sha256sum -c -
  tar -xzf "${libscca_build_dir}/libscca.tar.gz" -C "$libscca_build_dir"
  (
    cd "${libscca_build_dir}/libscca-${LIBSCCA_VERSION}"
    ./configure --enable-python
    make -j"$(nproc)"
    make install
    ldconfig
  )

  # `make install` always drops the compiled module into the generic,
  # unversioned /usr/local/lib/python3/dist-packages — confirmed live
  # against this exact release (--with-pythondir has no effect on this
  # particular path; it's hardcoded in pyscca/Makefile, not threaded
  # through from the top-level configure option). Modern Debian/Ubuntu
  # python3 only searches a VERSIONED .../python3.NN/dist-packages, which
  # that generic path isn't on, so `import pyscca` fails with the module
  # sitting right there unless it's also placed into the directory this
  # specific python3 build actually resolves.
  #
  # The installed filename isn't always plain "pyscca.so" — depending on
  # the libyal release and the Python version's build conventions, it can
  # come out ABI-tagged instead (e.g. "pyscca.cpython-314-x86_64-linux-gnu.so",
  # confirmed live on Python 3.14/libfsntfs's equivalent pyfsntfs module
  # below). Glob for whatever actually got installed rather than assuming
  # one fixed name.
  python_site_packages="$(python3 -c "import sysconfig; print(sysconfig.get_path('platlib'))")"
  mkdir -p "$python_site_packages"
  pyscca_so=(/usr/local/lib/python3/dist-packages/pyscca*.so)
  if [[ ! -e "${pyscca_so[0]}" ]]; then
    echo "ERROR: libscca built successfully but no pyscca*.so was found in /usr/local/lib/python3/dist-packages" >&2
    exit 1
  fi
  cp "${pyscca_so[@]}" "$python_site_packages/"

  rm -rf "$libscca_build_dir"
  trap - EXIT

  python3 -c "import pyscca; print('pyscca', pyscca.get_version())"
fi

# Same rationale as libscca above: Debian/Ubuntu ship no python3-libfsntfs
# package at all (as of writing), so there's no "too old" case to detect —
# just install if missing.
LIBFSNTFS_VERSION="20260827"
LIBFSNTFS_URL="https://github.com/libyal/libfsntfs/releases/download/${LIBFSNTFS_VERSION}/libfsntfs-experimental-${LIBFSNTFS_VERSION}.tar.gz"
LIBFSNTFS_SHA256="72f46ed374c5e61bf24bf840eed10869f593a0d1d9123d07212d0eb336a6eed7"

if ! python3 -c "import pyfsntfs" >/dev/null 2>&1; then
  echo "==> Building libfsntfs ${LIBFSNTFS_VERSION} from source (Windows Artifact Analysis \$MFT dependency)"
  DEBIAN_FRONTEND=noninteractive apt-get update -y
  DEBIAN_FRONTEND=noninteractive apt-get install -y build-essential pkg-config python3-dev python3-setuptools

  libfsntfs_build_dir="$(mktemp -d)"
  trap 'rm -rf "$libfsntfs_build_dir"' EXIT
  curl -fsSL -o "${libfsntfs_build_dir}/libfsntfs.tar.gz" "$LIBFSNTFS_URL"
  echo "${LIBFSNTFS_SHA256}  ${libfsntfs_build_dir}/libfsntfs.tar.gz" | sha256sum -c -
  tar -xzf "${libfsntfs_build_dir}/libfsntfs.tar.gz" -C "$libfsntfs_build_dir"
  (
    cd "${libfsntfs_build_dir}/libfsntfs-${LIBFSNTFS_VERSION}"
    ./configure --enable-python
    make -j"$(nproc)"
    make install
    ldconfig
  )

  # Same "make install drops the module in an unversioned dist-packages
  # path, and under a name that isn't always plain <module>.so" gotcha as
  # libscca above.
  python_site_packages="$(python3 -c "import sysconfig; print(sysconfig.get_path('platlib'))")"
  mkdir -p "$python_site_packages"
  pyfsntfs_so=(/usr/local/lib/python3/dist-packages/pyfsntfs*.so)
  if [[ ! -e "${pyfsntfs_so[0]}" ]]; then
    echo "ERROR: libfsntfs built successfully but no pyfsntfs*.so was found in /usr/local/lib/python3/dist-packages" >&2
    exit 1
  fi
  cp "${pyfsntfs_so[@]}" "$python_site_packages/"

  rm -rf "$libfsntfs_build_dir"
  trap - EXIT

  python3 -c "import pyfsntfs; print('pyfsntfs', pyfsntfs.get_version())"
fi

LIBESEDB_VERSION="20260704"
LIBESEDB_URL="https://github.com/libyal/libesedb/releases/download/${LIBESEDB_VERSION}/libesedb-experimental-${LIBESEDB_VERSION}.tar.gz"
LIBESEDB_SHA256="78f5e4cd11b551e673db270a9d40abf3c8ec8523b91939a9251ca80ee5a83bd1"

if ! python3 -c "import pyesedb" >/dev/null 2>&1; then
  echo "==> Building libesedb ${LIBESEDB_VERSION} from source (Windows Artifact Analysis SRUM dependency)"
  DEBIAN_FRONTEND=noninteractive apt-get update -y
  DEBIAN_FRONTEND=noninteractive apt-get install -y build-essential pkg-config python3-dev python3-setuptools

  libesedb_build_dir="$(mktemp -d)"
  trap 'rm -rf "$libesedb_build_dir"' EXIT
  curl -fsSL -o "${libesedb_build_dir}/libesedb.tar.gz" "$LIBESEDB_URL"
  echo "${LIBESEDB_SHA256}  ${libesedb_build_dir}/libesedb.tar.gz" | sha256sum -c -
  tar -xzf "${libesedb_build_dir}/libesedb.tar.gz" -C "$libesedb_build_dir"
  (
    cd "${libesedb_build_dir}/libesedb-${LIBESEDB_VERSION}"
    ./configure --enable-python
    make -j"$(nproc)"
    make install
    ldconfig
  )

  # Same "make install drops the module in an unversioned dist-packages
  # path, and under a name that isn't always plain <module>.so" gotcha as
  # libscca above.
  python_site_packages="$(python3 -c "import sysconfig; print(sysconfig.get_path('platlib'))")"
  mkdir -p "$python_site_packages"
  pyesedb_so=(/usr/local/lib/python3/dist-packages/pyesedb*.so)
  if [[ ! -e "${pyesedb_so[0]}" ]]; then
    echo "ERROR: libesedb built successfully but no pyesedb*.so was found in /usr/local/lib/python3/dist-packages" >&2
    exit 1
  fi
  cp "${pyesedb_so[@]}" "$python_site_packages/"

  rm -rf "$libesedb_build_dir"
  trap - EXIT

  python3 -c "import pyesedb; print('pyesedb', pyesedb.get_version())"
fi

# ── Disk image reading (Evidence Store disk explorer) ────────────────────────
# libyal libraries (LGPL-3.0) for src/lib/evidence/image-read.py: image formats,
# partition tables and file systems. Built from pinned release tarballs exactly
# like libscca/libfsntfs above. Rebuilt when the installed module reports a
# different version from the pin, so raising a pin upgrades it on the next update.
# A failed build only disables the formats that library reads; it never stops
# the install.
build_libyal() {
  local lib="$1" version="$2" flavour="$3" sha256="$4" module="$5"
  local installed
  installed="$(python3 -c "import ${module}; print(${module}.get_version())" 2>/dev/null || true)"
  [[ "$installed" == "$version" ]] && return 0

  echo "==> Building ${lib} ${version} from source (disk image reading${installed:+, replacing ${installed}})"
  if [[ -z "${LIBYAL_BUILD_DEPS_DONE:-}" ]]; then
    DEBIAN_FRONTEND=noninteractive apt-get update -y
    DEBIAN_FRONTEND=noninteractive apt-get install -y build-essential pkg-config python3-dev python3-setuptools zlib1g-dev libssl-dev
    LIBYAL_BUILD_DEPS_DONE=1
  fi
  local dir
  dir="$(mktemp -d)"
  (
    set -e
    curl -fsSL -o "${dir}/${lib}.tar.gz" "https://github.com/libyal/${lib}/releases/download/${version}/${lib}-${flavour}-${version}.tar.gz"
    echo "${sha256}  ${dir}/${lib}.tar.gz" | sha256sum -c -
    tar -xzf "${dir}/${lib}.tar.gz" -C "$dir"
    cd "${dir}/${lib}-${version}"
    ./configure --enable-python >/dev/null
    make -j"$(nproc)" >/dev/null
    make install >/dev/null
    ldconfig
    # Same versioned dist-packages gotcha as libscca above.
    local site so
    site="$(python3 -c "import sysconfig; print(sysconfig.get_path('platlib'))")"
    mkdir -p "$site"
    for so in /usr/local/lib/python3/dist-packages/${module}*.so; do
      [[ -e "$so" ]] && cp "$so" "$site/"
    done
    python3 -c "import ${module}; print('${module}', ${module}.get_version())"
  ) || echo "WARNING: ${lib} ${version} failed to build; the disk explorer can't read what it covers until it is installed"
  rm -rf "$dir"
}

# LUKS is read by image-read.py itself (libluksde has no LUKS2), with these two:
if ! python3 -c "import cryptography, argon2" >/dev/null 2>&1; then
  echo "==> Installing python3-cryptography and python3-argon2 (LUKS volumes in disk images)"
  DEBIAN_FRONTEND=noninteractive apt-get install -y python3-cryptography python3-argon2 \
    || echo "WARNING: python3-cryptography/python3-argon2 failed to install; LUKS volumes can't be unlocked"
fi

#            library    version   flavour       sha256                                                            module
build_libyal libewf     20260924  experimental  e2da4fdb8999b855948863d1bcb11e9427af959e789093491ed94dca397905b5  pyewf
build_libyal libvmdk    20260714  alpha         8f429818aac09bd0457e6f550d39e705787856f7523d7b3c82caa8ee759678b1  pyvmdk
build_libyal libvhdi    20260901  alpha         b5c6f10b94bdea5b902fc74a984f0ae4c29b9bb24f81b6318c5b38d60bba24f2  pyvhdi
build_libyal libqcow    20260703  alpha         d72f26f0c0610960bc02ec7c664b29d53c1e5744052a4eeea885ed502928c04b  pyqcow
build_libyal libvsmbr   20240505  experimental  64b73098192929944bb5fb13eebd0dc32ee35fcd8a7a74f29f1ada87a0d37845  pyvsmbr
build_libyal libfsext   20260821  experimental  1d06c00fb077c00110a0e5958555cf1ae9341ed436a4c1ad47513f0530466aab  pyfsext
build_libyal libfsfat   20260826  experimental  c9cc019b5e45944526aff44594475ea0ca5f75e13d2534a5a081632ef3fdbe3b  pyfsfat
build_libyal libfshfs   20260922  experimental  44e2b92fb9f6e54074615eabeb6908473eb20f00cfd05ca638802ad794c6a067  pyfshfs
build_libyal libfsapfs  20261030  experimental  c727d23197af3f2c9e39618545c4719366633a666725b83be2a3214a48a11df5  pyfsapfs
build_libyal libvshadow  20260714  alpha         7e5a044f890097be8c401d91ef61322c31fe38e3c1fd3ae0973174d6c7569bd0  pyvshadow
build_libyal libbde      20260916  alpha         22a27c81f7e8a513235c18d642889b690fefd34aa5ee687929103be62246da68  pybde

if [[ ! -x "${APP_DIR}/.venvs/winartifacts/bin/python3" ]]; then
  echo "==> Creating Windows Artifact Analysis venv"
  # python3-venv isn't pulled in by the libscca branch above when libscca
  # is already new enough to skip it — needed unconditionally here for
  # `python3 -m venv` itself. No-op (apt skips it instantly) if already present.
  if ! dpkg -s python3-venv >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -y
    DEBIAN_FRONTEND=noninteractive apt-get install -y python3-venv
  fi
  mkdir -p "${APP_DIR}/.venvs"
  chown "${SERVICE_USER}:${SERVICE_USER}" "${APP_DIR}/.venvs"
  runuser -u "$SERVICE_USER" -- bash -lc "python3 -m venv '${APP_DIR}/.venvs/winartifacts'"
fi

# Always re-run pip install against the current package list (not just on
# first creation) — pip itself is idempotent for already-satisfied
# packages, and this is what actually backfills a NEW dependency (like
# minidump, added after this venv already existed on an already-deployed
# instance) onto every instance that updates in place, not just fresh
# installs. Matches this script's own stated idempotency goal — see the
# header comment on why provision.sh alone isn't enough.
#
# bits_parser does NOT go in this venv (see the separate winartifacts-bits
# venv below) — confirmed directly in this sandbox: bits_parser==1.0.1
# hard-pins construct==2.8.12 and genuinely needs its old `Embedded` API
# (removed in construct 2.10+), while regipy needs construct>=2.10 for
# `EnumIntegerString` (added in 2.10). Neither package can be loosened to
# meet the other — this isn't a resolver quirk, it's a real API
# incompatibility — so whichever package pip installs second silently
# breaks the other's import. They're invoked as separate subprocesses
# anyway (registry-engine.ts / bits-engine.ts each spawn their own
# python3), so there's no need for them to share an interpreter.
# python-evtx (pure Python, Apache-2.0) converts raw .evtx uploads to Event
# XML for Log Analysis (src/lib/log-analysis/evtx-to-xml.py) — same venv,
# no C dependency. Every other Stage-2 Windows Artifact parser
# (wmi/defender/app-artifact/logfile/payload/search-sqlite) is stdlib-only;
# bits-ese-parse.py reuses the system python3 + pyesedb built above.
echo "==> Installing regipy, LnkParse3, olefile, minidump, python-evtx (Windows Artifact Analysis pure-Python dependencies)"
runuser -u "$SERVICE_USER" -- bash -lc "
  '${APP_DIR}/.venvs/winartifacts/bin/pip' install --upgrade pip &&
  '${APP_DIR}/.venvs/winartifacts/bin/pip' install 'regipy[full]' LnkParse3 olefile minidump python-evtx
" || echo "WARNING: one or more pure-Python Windows Artifact Analysis dependencies failed to install — affected artifact types will be unavailable until installed manually"

if [[ ! -x "${APP_DIR}/.venvs/winartifacts-bits/bin/python3" ]]; then
  echo "==> Creating BITS job database venv (kept separate from the main winartifacts venv — see the comment above)"
  mkdir -p "${APP_DIR}/.venvs"
  chown "${SERVICE_USER}:${SERVICE_USER}" "${APP_DIR}/.venvs"
  runuser -u "$SERVICE_USER" -- bash -lc "python3 -m venv '${APP_DIR}/.venvs/winartifacts-bits'"
fi

echo "==> Installing bits_parser (BITS job database dependency, isolated venv)"
runuser -u "$SERVICE_USER" -- bash -lc "
  '${APP_DIR}/.venvs/winartifacts-bits/bin/pip' install --upgrade pip &&
  '${APP_DIR}/.venvs/winartifacts-bits/bin/pip' install bits_parser
" || echo "WARNING: bits_parser failed to install — BITS job database parsing will be unavailable until installed manually"

# ── Evidence Store default storage source ────────────────────────────────────
# Not a Windows Artifact dependency, but this is the Core script that runs as root on fresh
# installs (provision.sh) and on every Core update (forensicator-update.sh's do_install()
# runs the NEW release's copy), so it is how an existing instance gets the directory.
# Deliberately outside APP_DIR: the updater snapshots APP_DIR before every update and wipes
# and restores it on rollback, which would copy (or lose) multi-GB evidence. Admins add
# more storage (attached drives) in Settings > Evidence Storage.
EVIDENCE_STORE_DIR="${EVIDENCE_STORE_DIR:-/var/lib/forensicator/evidence-store}"
if [[ ! -d "$EVIDENCE_STORE_DIR" ]]; then
  echo "==> Creating the Evidence Store directory ${EVIDENCE_STORE_DIR}"
  install -d -m 755 "$(dirname "$EVIDENCE_STORE_DIR")"
  install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 750 "$EVIDENCE_STORE_DIR"
fi

# ── Old update backups ───────────────────────────────────────────────────────
# Also not a Windows Artifact dependency: run from here so the update that ships
# prune-update-backups.sh prunes too (the updater running it is the installed,
# older one). The backup this update just made is the newest, so it is kept.
if [[ -d "${APP_DIR}/backups" ]]; then
  echo "==> Removing old update backups (FORENSICATOR_KEEP_BACKUPS, default 5)"
  bash "${APP_DIR}/deploy/prune-update-backups.sh" "${APP_DIR}/backups" \
    || echo "WARNING: could not prune old update backups in ${APP_DIR}/backups"
fi
