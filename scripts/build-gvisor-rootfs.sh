#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
usage: build-gvisor-rootfs.sh OUTPUT CHAMBER NODE CORE ADAPTER_ARTIFACT ADAPTER_LOCK

Assembles one root-owned immutable Cadenza Chamber rootfs from explicit inputs.
OUTPUT must not exist. Run as root on the target Linux architecture.
EOF
}

if [[ $# -ne 6 ]]; then
  usage >&2
  exit 64
fi
if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
  echo "build-gvisor-rootfs.sh must run as root" >&2
  exit 77
fi

output=$1
chamber=$2
node=$3
core=$4
adapter_artifact=$5
adapter_lock=$6

if [[ -e "$output" ]]; then
  echo "rootfs output already exists: $output" >&2
  exit 73
fi
for input in "$chamber" "$node" "$core" "$adapter_lock"; do
  if [[ ! -f "$input" || -L "$input" ]]; then
    echo "rootfs input must be a regular non-symlink file: $input" >&2
    exit 66
  fi
done
if [[ ! -d "$adapter_artifact" || -L "$adapter_artifact" ]]; then
  echo "adapter artifact must be a non-symlink directory: $adapter_artifact" >&2
  exit 66
fi
if find "$adapter_artifact" -type l -print -quit | grep -q .; then
  echo "adapter artifact cannot contain symlinks" >&2
  exit 66
fi

for binary in "$chamber" "$node"; do
  if ldd "$binary" 2>&1 | grep -q "not found"; then
    echo "rootfs binary has an unresolved shared library: $binary" >&2
    ldd "$binary" >&2
    exit 69
  fi
done

install -d -m 0755 "$output"
trap 'rm -rf -- "$output"' ERR
install -d -m 0755 \
  "$output/etc" \
  "$output/lib" \
  "$output/opt/cadenza/bin" \
  "$output/opt/cadenza/core" \
  "$output/opt/cadenza/adapters/typescript" \
  "$output/tmp"

printf '%s\n' \
  'root:x:0:0:root:/root:/sbin/nologin' \
  'cadenza:x:65532:65532:cadenza:/:/sbin/nologin' \
  >"$output/etc/passwd"
printf '%s\n' 'root:x:0:' 'cadenza:x:65532:' >"$output/etc/group"

install -m 0555 "$chamber" "$output/opt/cadenza/bin/cadenza-chamber"
install -m 0555 "$node" "$output/opt/cadenza/bin/node"
install -m 0444 "$core" "$output/opt/cadenza/core/index.mjs"
cp -a -- "$adapter_artifact" "$output/opt/cadenza/adapters/typescript/artifact"
install -m 0444 \
  "$adapter_lock" \
  "$output/opt/cadenza/adapters/typescript/package-lock.json"

mapfile -t libraries < <(
  for binary in "$chamber" "$node"; do
    ldd "$binary" | awk '
      /=> \/[^ ]+/ { print $3 }
      /^[[:space:]]*\/[^ ]+[[:space:]]+\(/ { print $1 }
    '
  done | sort -u
)
if [[ ${#libraries[@]} -eq 0 ]]; then
  echo "rootfs assembly found no shared libraries" >&2
  exit 69
fi
for library in "${libraries[@]}"; do
  mode=0444
  case "$(basename "$library")" in
    ld-linux-*|libc.so.*) mode=0555 ;;
  esac
  install -D -m "$mode" "$library" "$output$library"
done

chown -R root:root "$output"
find "$output" -type d -exec chmod 0555 {} +
find "$output" -type f -exec chmod 0444 {} +
for library in "${libraries[@]}"; do
  case "$(basename "$library")" in
    ld-linux-*|libc.so.*) chmod 0555 "$output$library" ;;
  esac
done
chmod 0555 \
  "$output/opt/cadenza/bin/cadenza-chamber" \
  "$output/opt/cadenza/bin/node"
for adapter_executable in \
  "$output/opt/cadenza/adapters/typescript/artifact/node_modules/typescript/bin/tsc" \
  "$output/opt/cadenza/adapters/typescript/artifact/node_modules/typescript/bin/tsserver"; do
  if [[ -f "$adapter_executable" ]]; then
    chmod 0555 "$adapter_executable"
  fi
done

if ! chroot "$output" /opt/cadenza/bin/node --version >/dev/null; then
  echo "assembled rootfs cannot execute the supplied Node runtime" >&2
  exit 70
fi

trap - ERR
printf 'assembled immutable rootfs: %s\n' "$output"
sha256sum \
  "$output/opt/cadenza/bin/cadenza-chamber" \
  "$output/opt/cadenza/bin/node" \
  "$output/opt/cadenza/core/index.mjs" \
  "$output/opt/cadenza/adapters/typescript/artifact/adapter-artifact.json" \
  "$output/opt/cadenza/adapters/typescript/package-lock.json"
