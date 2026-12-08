#!/usr/bin/env bash
# Export only verified layers, with a bounded optional cache and disk reserve.
set -euo pipefail

max_bytes=$((4 * 1024 * 1024 * 1024))
reserve_bytes=$((2 * 1024 * 1024 * 1024))
export_pid=""
echo 'ready=false' >> "$GITHUB_OUTPUT"

cleanup() {
  if [[ -n "$export_pid" ]] && kill -0 "$export_pid" 2>/dev/null; then
    kill "$export_pid" 2>/dev/null || true
    wait "$export_pid" 2>/dev/null || true
  fi
  rm -rf -- "$NEXT_CACHE_DIR"
}
trap cleanup EXIT
trap 'exit 0' INT TERM
rm -rf -- "$NEXT_CACHE_DIR"

free_bytes() {
  local blocks block_size
  read -r blocks block_size < <(stat -f -c '%a %S' "$(dirname "$NEXT_CACHE_DIR")")
  echo "$((blocks * block_size))"
}

if (( $(free_bytes) < max_bytes + reserve_bytes )); then
  echo '::notice::Skipping optional cache export: insufficient disk headroom'
  exit 0
fi

# Export one final target rather than overwriting the cache index twice.
# When both images ran, the frontend target retains their common native-package
# stages; inexpensive backend application layers may need rebuilding next time.
args=()
if [[ "$BUILD_FRONTEND" == true ]]; then
  context=frontend
  args+=(--build-arg NEXT_PUBLIC_API_URL=https://localhost:8443/backend)
elif [[ "$BUILD_BACKEND" == true ]]; then
  context=backend
else
  exit 0
fi

# Reuse the same builder after migration/source/hash checks succeeded. This pass
# only exports cache; it does not replace either loaded, verified image.
docker buildx build --progress plain "${args[@]}" \
  --cache-to "type=local,dest=$NEXT_CACHE_DIR,mode=max,ignore-error=true" \
  --output type=cacheonly "$context" &
export_pid=$!
while kill -0 "$export_pid" 2>/dev/null; do
  cache_bytes=0
  if [[ -d "$NEXT_CACHE_DIR" ]]; then
    cache_bytes=$(du -sb "$NEXT_CACHE_DIR" | cut -f1)
  fi
  if (( cache_bytes > max_bytes || $(free_bytes) < reserve_bytes )); then
    echo '::notice::Discarding optional cache export: size or disk budget reached'
    exit 0
  fi
  sleep 2
done
if ! wait "$export_pid"; then
  echo '::notice::Optional cache export failed; verified images are unaffected'
  exit 0
fi
export_pid=""
if [[ ! -f "$NEXT_CACHE_DIR/index.json" ]] || (( $(du -sb "$NEXT_CACHE_DIR" | cut -f1) > max_bytes )); then
  echo '::notice::Skipping incomplete or oversized cache'
  exit 0
fi
rm -rf -- "$CACHE_DIR"
mv -- "$NEXT_CACHE_DIR" "$CACHE_DIR"
echo "Prepared $(du -sb "$CACHE_DIR" | cut -f1) bytes of build cache in ${SECONDS}s."
echo 'ready=true' >> "$GITHUB_OUTPUT"

