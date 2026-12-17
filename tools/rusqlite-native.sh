#!/bin/sh -e
# Builds rusqlite's bundled SQLCipher from the sqlcipher.c in SQLCIPHER_DIR, the shipped sources unless set, and runs rusqlite's own tests on it.
# The rusqlite release is the one interop/web resolves.

cd "$(dirname "$0")/.."
ROOT=$(pwd)
SOURCES=${SQLCIPHER_DIR:-$ROOT/sqlcipher}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

version=$(cargo metadata --locked --format-version 1 --manifest-path interop/web/Cargo.toml |
    jq -r '.packages[] | select(.name == "rusqlite") | .version')
[ -n "$version" ] || { echo "interop/web resolves no rusqlite" >&2; exit 1; }
if [ -n "${SQLCIPHER_DIR:-}" ] && [ -z "${LIBSQLITE3_FLAGS:-}" ]; then
    # 5.x refuses to build with direct overflow reads, which 4.x only uses as a shortcut.
    export LIBSQLITE3_FLAGS="-DSQLITE_DIRECT_OVERFLOW_READ=0"
fi
git init -q "$WORK/rusqlite"
git -C "$WORK/rusqlite" fetch -q --depth 1 https://github.com/rusqlite/rusqlite.git "refs/tags/v$version"
git -C "$WORK/rusqlite" checkout -q FETCH_HEAD
cd "$WORK/rusqlite"
# libsqlite3-sys compiles the sqlcipher-src release it pins exactly, so a copy of that release carries these sources.
# The host filter leaves out the release the Wasm-only sqlite-wasm-rs may pin.
host=$(rustc -vV | sed -n 's/^host: //p')
src=$(cargo metadata --format-version 1 --features bundled-sqlcipher --filter-platform "$host" |
    jq -r '.packages[] | select(.name == "sqlcipher-src") | .manifest_path' | xargs dirname)
[ -f "$src/sqlcipher/sqlcipher.c" ] || { echo "rusqlite $version resolves no sqlcipher-src" >&2; exit 1; }
cp -R "$src" "$WORK/sqlcipher-src"
chmod -R u+w "$WORK/sqlcipher-src"
cp "$SOURCES/sqlcipher.c" "$SOURCES/sqlite3.h" "$SOURCES/sqlite3ext.h" "$WORK/sqlcipher-src/sqlcipher/"
printf '\n[patch.crates-io]\nsqlcipher-src = { path = "%s" }\n' "$WORK/sqlcipher-src" >> Cargo.toml
cargo test --features "backup blob chrono functions limits load_extension serde_json trace vtab bundled-sqlcipher-vendored-openssl"
