<?php

namespace Oidc;

use Closure;
use Illuminate\Http\Request;

final class RecentAdmin
{
    public function handle(Request $request, Closure $next)
    {
        abort_unless($request->user()?->root_admin && app(Login::class)->recent($request->user()), 403,
            'Sign in again before changing the OIDC connection.');
        $connection = app(Connection::class);
        $previous = $connection->version();
        $response = $next($request);
        if ($response->isSuccessful() && (!$connection->setting('enabled') || $connection->version() !== $previous)) {
            Revoke::clear();
        }
        return $response;
    }
}
