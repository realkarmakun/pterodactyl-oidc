<?php

namespace Oidc;

use Carbon\CarbonImmutable;
use Closure;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Signer\Hmac\Sha256;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Token\Parser;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use Pterodactyl\Enum\JwtScope;
use Pterodactyl\Models\Backup;
use Pterodactyl\Models\Server;
use Pterodactyl\Services\Nodes\NodeJwt;

/** Keep delegated credentials within the lifetime of the group check that authorized them. */
final class BoundNodeCredential
{
    public function handle(Request $request, Closure $next)
    {
        $response = $next($request);
        $user = $request->user();
        $server = $request->route('server');
        if (!$response instanceof JsonResponse || !$response->isSuccessful() || !$user || !$server instanceof Server
            || $user->getRawOriginal('root_admin') || $user->id === $server->owner_id) {
            return $response;
        }
        $access = app(Access::class)->grants($user);
        if (!$access['admin'] && empty($access['servers'][$server->id])) {
            return $response;
        }
        $deadline = $access['expires'] - 1; // Wings accepts a JWT throughout its exp second.
        $backup = $request->route('backup');
        if ($backup instanceof Backup && $backup->disk === Backup::ADAPTER_AWS_S3) {
            // The core S3 adapter produces a five-minute signature.
            abort_if(time() + 301 > $deadline, 403, 'Membership must refresh before issuing a download URL.');
            return $response;
        }
        $body = $response->getData(true);
        $socket = $request->routeIs('api:client:server.ws');
        $url = $socket ? null : $body['attributes']['url'];
        if ($socket) {
            $encoded = $body['data']['token'];
        } else {
            parse_str(parse_url($url, PHP_URL_QUERY) ?? '', $parameters);
            $encoded = $parameters['token'] ?? '';
        }
        $jwt = (new Parser(new JoseEncoder()))->parse($encoded);
        if ($jwt->claims()->get('exp')->getTimestamp() <= $deadline) {
            return $response;
        }
        abort_if(time() >= $deadline, 403);
        $node = $socket && $server->transfer?->archived ? $server->transfer->newNode : $server->node;
        (new SignedWith(new Sha256(), InMemory::plainText($node->getDecryptedKey())))->assert($jwt);
        $scope = JwtScope::from($jwt->claims()->get('scope'));
        $claims = ['server_uuid' => $server->uuid];
        foreach (match ($scope) {
            JwtScope::Websocket => ['permissions'],
            JwtScope::FileDownload => ['file_path'],
            JwtScope::BackupDownload => ['backup_uuid'],
            JwtScope::FileUpload => [],
            default => throw new \UnexpectedValueException('Unexpected node credential scope.'),
        } as $claim) {
            $claims[$claim] = $jwt->claims()->get($claim);
        }
        $replacement = app(NodeJwt::class)->issue($node, $scope, $user->id.$server->uuid,
            CarbonImmutable::createFromTimestampUTC($deadline), $user, $claims)->toString();
        if ($socket) {
            $body['data']['token'] = $replacement;
        } else {
            $body['attributes']['url'] = explode('?', $url, 2)[0].'?token='.$replacement;
        }
        return $response->setData($body);
    }
}
