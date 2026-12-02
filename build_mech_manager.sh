#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$SCRIPT_DIR"

BUILD_OBJ_DIR=$(mktemp -d "${TMPDIR:-/tmp}/mech_manager_build.XXXXXX")
cleanup() {
    rm -rf "$BUILD_OBJ_DIR"
}
trap cleanup EXIT INT TERM

SQLITE_FLAG="-L-l:libsqlite3.so.0"
for s in \
    /usr/lib/x86_64-linux-gnu/libsqlite3.so \
    /usr/lib/aarch64-linux-gnu/libsqlite3.so \
    /usr/lib/libsqlite3.so; do
    if [ -e "$s" ] && [ "$(uname -m)" = "aarch64" -o "$s" != "/usr/lib/aarch64-linux-gnu/libsqlite3.so" ]; then
        SQLITE_FLAG="-L-lsqlite3"
        break
    fi
done

ARCH_FLAG=""
case "$(uname -m 2>/dev/null || echo x86_64)" in
    x86_64|amd64) ARCH_FLAG="-mcpu=x86-64 -mattr=-avx,-avx2,-bmi,-bmi2,-fma,-lzcnt" ;;
esac

echo "[MECH-MANAGER] Compiling Native Dlang Fleet Orchestrator (ldc2 -wi) in $SCRIPT_DIR..."
# shellcheck disable=SC2086
ldc2 -wi -O3 $ARCH_FLAG \
    -link-defaultlib-shared \
    $SQLITE_FLAG \
    -od="$BUILD_OBJ_DIR" \
    -of="$SCRIPT_DIR/mech_manager_server.new" \
    source/main.d \
    source/db.d \
    source/fleet_client.d \
    source/http_server.d

mv -f "$SCRIPT_DIR/mech_manager_server.new" "$SCRIPT_DIR/mech_manager_server"
chmod +x "$SCRIPT_DIR/mech_manager_server"
echo "[OK] Built $SCRIPT_DIR/mech_manager_server ($(ls -lh "$SCRIPT_DIR/mech_manager_server" | awk '{print $5}'))"
