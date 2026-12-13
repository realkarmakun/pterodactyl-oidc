#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
engine=${CONTAINER_ENGINE:-podman}
version=$(node -p "require('./extension.json').version")
archive="oidc-$version.pteroext"
npm ci
npm run typecheck
npm test
npm run build
sh scripts/check-php.sh
mkdir -p ../release
"$engine" run --rm --network none --entrypoint php \
  -e APP_ENVIRONMENT_ONLY=true -e CACHE_STORE=array -e DB_CONNECTION=sqlite -e DB_DATABASE=:memory: \
  -v "$PWD:/ext:ro" -v "$PWD/../release:/out" ghcr.io/pterodactyl/panel:v2.0.0 \
  artisan p:extension:pack /ext --output="/out/$archive" --force
cmp ../LICENSE resources/licenses/LGPL-3.0.txt
for notice in resources/licenses/*; do
  unzip -p "../release/$archive" "$notice" | cmp "$notice" -
done
(cd ../release && sha256sum "$archive" > "$archive.sha256")
