#!/usr/bin/env bash
# Deterministic v1.2 Debian amd64 Package Builder & Gate Runner for Mech-Manager
# Conforms strictly to PACKAGING_LAW_v1.2.md
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
MECH_SCRIPTS_DIR="${MECH_SCRIPTS_DIR:-$REPO_ROOT/../scripts}"

PKG_NAME="mech-manager"
PKG_VERSION="${PKG_VERSION:-1.2.1}"
ARCH="amd64"
DEB_FILE="${PKG_NAME}_${PKG_VERSION}_${ARCH}.deb"
DIST_DIR="$REPO_ROOT/dist"

if [ ! -f "$MECH_SCRIPTS_DIR/configure_forgejo_apt.sh" ]; then
    echo "[FAIL] Missing $MECH_SCRIPTS_DIR/configure_forgejo_apt.sh" >&2
    exit 1
fi

STAGE_TMP="$(mktemp -d /tmp/mech-manager-deb.XXXXXX)"
cleanup() {
    rm -rf "$STAGE_TMP"
    rm -f "$REPO_ROOT/mech_manager_server" "$REPO_ROOT/mech_manager_server.new"
}
trap cleanup EXIT

echo "==> [1/4] Running mech-fleet-apt & migrate-opt-manager isolated --selftest gates..."
python3 "$REPO_ROOT/scripts/mech-fleet-apt" --selftest
python3 "$REPO_ROOT/scripts/migrate-opt-manager" --selftest

echo "==> [2/4] Compiling Mech-Manager (ldc2 -O3 -release) & running daemon --selftest..."
SQLITE_FLAG="-L-l:libsqlite3.so.0"
for s in /usr/lib/x86_64-linux-gnu/libsqlite3.so /usr/lib/libsqlite3.so; do
    if [ -e "$s" ]; then
        SQLITE_FLAG="-L-lsqlite3"
        break
    fi
done

ldc2 -O3 -release -boundscheck=on -wi \
    -mcpu=x86-64 -mattr=-avx,-avx2,-bmi,-bmi2,-fma,-lzcnt \
    -link-defaultlib-shared \
    "$SQLITE_FLAG" \
    -od="$STAGE_TMP/objs" \
    -of="$STAGE_TMP/mech_manager_server" \
    "$REPO_ROOT/source/main.d" \
    "$REPO_ROOT/source/db.d" \
    "$REPO_ROOT/source/fleet_client.d" \
    "$REPO_ROOT/source/http_server.d"

cp -f "$REPO_ROOT/scripts/mech-fleet-apt" "$STAGE_TMP/mech-fleet-apt"
chmod 0755 "$STAGE_TMP/mech-fleet-apt"
"$STAGE_TMP/mech_manager_server" --version
"$STAGE_TMP/mech_manager_server" --selftest

echo "==> [3/4] Staging FHS v1.2 rootfs..."
PKGROOT="$STAGE_TMP/pkgroot"
mkdir -p \
    "$PKGROOT/DEBIAN" \
    "$PKGROOT/usr/lib/mech/mech-manager/ui" \
    "$PKGROOT/usr/bin" \
    "$PKGROOT/etc/mech/packages.d" \
    "$PKGROOT/lib/systemd/system"

sed \
    -e "s/@VERSION@/${PKG_VERSION}/g" \
    -e "s/@ARCH@/${ARCH}/g" \
    "$REPO_ROOT/packaging/DEBIAN/control.in" > "$PKGROOT/DEBIAN/control"

install -m 0644 "$REPO_ROOT/packaging/DEBIAN/conffiles" "$PKGROOT/DEBIAN/conffiles"
install -m 0755 "$REPO_ROOT/packaging/DEBIAN/postinst"  "$PKGROOT/DEBIAN/postinst"
install -m 0755 "$REPO_ROOT/packaging/DEBIAN/prerm"     "$PKGROOT/DEBIAN/prerm"
install -m 0755 "$REPO_ROOT/packaging/DEBIAN/postrm"    "$PKGROOT/DEBIAN/postrm"

strip --strip-unneeded "$STAGE_TMP/mech_manager_server"
objdump -d "$STAGE_TMP/mech_manager_server" > "$STAGE_TMP/disasm.txt"
FORBIDDEN_HITS="$(grep -Ec '%ymm|%zmm|\b(vmov|vpxor|vxorps|vxorpd|vpadd|vpsub|vpcmpeq|vzeroupper|shlx|shrx|sarx|mulx|rorx|bzhi|pdep|pext|lzcnt)\b' "$STAGE_TMP/disasm.txt" || true)"
if [ "$FORBIDDEN_HITS" -ne 0 ]; then
    echo "[FAIL] Non-portable AVX/BMI2/FMA/LZCNT instructions ($FORBIDDEN_HITS hits) leaked into mech_manager_server!" >&2
    exit 1
fi
echo "[PASS] Atom-ISA gate verified: 0 AVX/AVX2/BMI2/FMA/LZCNT instructions in mech_manager_server."
install -m 0755 "$STAGE_TMP/mech_manager_server"            "$PKGROOT/usr/lib/mech/mech-manager/mech_manager_server"
install -m 0755 "$REPO_ROOT/scripts/mech-fleet-apt"         "$PKGROOT/usr/lib/mech/mech-manager/mech-fleet-apt"
install -m 0755 "$REPO_ROOT/scripts/migrate-opt-manager"    "$PKGROOT/usr/lib/mech/mech-manager/migrate-opt-manager"
install -m 0755 "$MECH_SCRIPTS_DIR/configure_forgejo_apt.sh" "$PKGROOT/usr/lib/mech/mech-manager/configure_forgejo_apt.sh"
install -m 0644 "$REPO_ROOT/LICENSE"                        "$PKGROOT/usr/lib/mech/mech-manager/LICENSE"
install -m 0644 "$REPO_ROOT/NOTICE"                         "$PKGROOT/usr/lib/mech/mech-manager/NOTICE"
install -m 0644 "$REPO_ROOT/ui/"*                           "$PKGROOT/usr/lib/mech/mech-manager/ui/"

ln -s ../lib/mech/mech-manager/mech-fleet-apt               "$PKGROOT/usr/bin/mech-fleet-apt"
ln -s ../lib/mech/mech-manager/migrate-opt-manager          "$PKGROOT/usr/bin/migrate-opt-manager"

install -m 0644 "$REPO_ROOT/packaging/manager.conf"         "$PKGROOT/etc/mech/manager.conf"
install -m 0644 "$REPO_ROOT/packaging/mech-manager.json"    "$PKGROOT/etc/mech/packages.d/mech-manager.json"
install -m 0644 "$REPO_ROOT/packaging/mech-manager.service" "$PKGROOT/lib/systemd/system/mech-manager.service"

echo "==> [4/4] Building .deb & running Debian FHS v1.2 smoke checks..."
OUT_TMP_DEB="$STAGE_TMP/$DEB_FILE"
dpkg-deb --build --root-owner-group "$PKGROOT" "$OUT_TMP_DEB" >/dev/null

dpkg-deb --contents "$OUT_TMP_DEB" > "$STAGE_TMP/contents.txt"
dpkg-deb --info "$OUT_TMP_DEB" > "$STAGE_TMP/info.txt"
awk '{print $6}' "$STAGE_TMP/contents.txt" > "$STAGE_TMP/paths.txt"

grep -q "Architecture: amd64" "$STAGE_TMP/info.txt"

for req in \
    "./usr/lib/mech/mech-manager/mech_manager_server" \
    "./usr/lib/mech/mech-manager/mech-fleet-apt" \
    "./usr/lib/mech/mech-manager/migrate-opt-manager" \
    "./usr/lib/mech/mech-manager/configure_forgejo_apt.sh" \
    "./usr/lib/mech/mech-manager/ui/index.html" \
    "./usr/bin/mech-fleet-apt" \
    "./usr/bin/migrate-opt-manager" \
    "./etc/mech/manager.conf" \
    "./etc/mech/packages.d/mech-manager.json" \
    "./lib/systemd/system/mech-manager.service"; do
    if ! grep -Fxq "$req" "$STAGE_TMP/paths.txt"; then
        echo "[FAIL] Missing required FHS path in .deb: $req" >&2
        exit 1
    fi
done

if grep -Eq '\.(sqlite|db)$|__pycache__|\.pyc|(^|/)\.env$' "$STAGE_TMP/paths.txt"; then
    echo "[FAIL] Forbidden runtime database or cache file leaked into .deb!" >&2
    exit 1
fi

while IFS= read -r cf; do
    [ -z "$cf" ] && continue
    case "$cf" in
        /etc/mech/*) ;;
        *) echo "[FAIL] Conffile $cf does not start with /etc/mech/" >&2; exit 1 ;;
    esac
    if [ ! -f "$PKGROOT$cf" ]; then
        echo "[FAIL] Conffile $cf missing from staged rootfs" >&2
        exit 1
    fi
done < "$PKGROOT/DEBIAN/conffiles"

UNIT_FILE="$PKGROOT/lib/systemd/system/mech-manager.service"
grep -q "^Restart=on-failure" "$UNIT_FILE"
grep -q "^After=network-online.target" "$UNIT_FILE"
grep -q "^Wants=network-online.target" "$UNIT_FILE"
grep -q "^ReadWritePaths=/var/lib/mech/mech-manager" "$UNIT_FILE"
grep -q "^ProtectSystem=strict" "$UNIT_FILE"

# Run stripped packaged binary --selftest inside PKGROOT
"$PKGROOT/usr/lib/mech/mech-manager/mech_manager_server" --selftest

mkdir -p "$DIST_DIR"
cp -f "$OUT_TMP_DEB" "$DIST_DIR/$DEB_FILE"
echo "[PASS] Built and verified $DIST_DIR/$DEB_FILE ($(stat -c '%s' "$DIST_DIR/$DEB_FILE") bytes)"
