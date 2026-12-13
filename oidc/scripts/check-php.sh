#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
engine=${CONTAINER_ENGINE:-podman}
"$engine" run --rm --network none --entrypoint sh \
  -e APP_ENV=testing -e APP_ENVIRONMENT_ONLY=true \
  -e APP_KEY=base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= \
  -e CACHE_STORE=array -e DB_CONNECTION=sqlite -e DB_DATABASE=:memory: \
  -v "$PWD:/ext:ro" ghcr.io/pterodactyl/panel:v2.0.0 -ec '
    find /ext/src /ext/routes /ext/database -name "*.php" -exec php -l {} + >/dev/null
    php /ext/tests/jwt.php
    php /ext/tests/membership.php
    php artisan p:extension:doctor /ext
  '
