<?php

declare(strict_types=1);

namespace Oidc;

use DomainException;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Pterodactyl\Services\Extensions\ExtensionSettingsRegistry;
use RuntimeException;

final class Connection
{
    public function setting(string $key): mixed
    {
        return app(ExtensionSettingsRegistry::class)->get('oidc')->get($key);
    }

    public function callback(): string
    {
        $url = rtrim(config('app.url'), '/').'/extensions/oidc/callback';
        throw_unless(str_starts_with($url, 'https://'), DomainException::class, 'Configure an HTTPS Panel URL.');
        return $url;
    }

    public function version(): string
    {
        $settings = array_map($this->setting(...), ['issuer', 'client_id', 'client_secret', 'scopes', 'groups_claim']);
        $settings[] = (new \Pterodactyl\Services\Extensions\ExtensionSettings('oidc'))->get('generation');
        return hash('sha256', serialize($settings));
    }

    private function endpoint(string $url): array
    {
        $parts = parse_url($url);
        $issuer = parse_url($this->setting('issuer'));
        if (!$parts || ($parts['scheme'] ?? '') !== 'https' || isset($parts['user']) || isset($parts['pass'])
            || isset($parts['fragment']) || empty($parts['host']) || $parts['host'] !== ($issuer['host'] ?? null)
            || ($parts['port'] ?? 443) !== ($issuer['port'] ?? 443)) {
            throw new DomainException('Endpoint is outside the configured HTTPS issuer origin.');
        }
        return $parts;
    }

    private function request(string $url, array $form = [], ?string $bearer = null): array
    {
        $parts = $this->endpoint($url);
        $host = $parts['host'];
        throw_unless(filter_var($host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)
            && !filter_var($host, FILTER_VALIDATE_IP), DomainException::class, 'Issuer must use a DNS name.');
        $addresses = gethostbynamel($host);
        throw_unless($addresses, RuntimeException::class, 'Provider DNS unavailable.');
        $ip = $addresses[0];
        $privateHosts = explode(',', (string) getenv('OIDC_PRIVATE_ISSUER_HOSTS'));
        throw_unless(filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_GLOBAL_RANGE)
            || in_array($host, $privateHosts, true), DomainException::class, 'Private issuer requires operator configuration.');
        $http = Http::acceptJson()->withoutRedirecting()->connectTimeout(3)->timeout(8)
            ->withOptions(['proxy' => '', 'curl' => [CURLOPT_RESOLVE => [$host.':'.($parts['port'] ?? 443).':'.$ip]]]);
        if ($form) {
            $response = $http->asForm()->withBasicAuth(rawurlencode($this->setting('client_id')),
                rawurlencode($this->setting('client_secret')))->post($url, $form);
        } else {
            if ($bearer !== null) {
                $http->withToken($bearer);
            }
            $response = $http->get($url);
        }
        if ($response->status() === 401 || $response->json('error') === 'invalid_grant') {
            throw new CredentialRejected();
        }
        throw_unless($response->successful(), RuntimeException::class, 'Provider request failed.');
        $result = $response->json();
        throw_unless(is_array($result), DomainException::class, 'Invalid provider response.');
        return $result;
    }

    private function discovery(): array
    {
        $issuer = $this->setting('issuer');
        return Cache::remember('oidc:discovery:'.hash('sha256', $issuer), 300, function () use ($issuer) {
            $metadata = $this->request(rtrim($issuer, '/').'/.well-known/openid-configuration');
            throw_unless(($metadata['issuer'] ?? null) === $issuer, DomainException::class, 'Issuer mismatch.');
            foreach (['authorization_endpoint', 'token_endpoint', 'jwks_uri', 'userinfo_endpoint'] as $name) {
                $this->endpoint($metadata[$name] ?? '');
            }
            return $metadata;
        });
    }

    public function authorization(array $flow): string
    {
        $endpoint = $this->discovery()['authorization_endpoint'];
        return $endpoint.(str_contains($endpoint, '?') ? '&' : '?').http_build_query([
            'client_id' => $this->setting('client_id'), 'redirect_uri' => $this->callback(),
            'response_type' => 'code', 'scope' => $this->setting('scopes'),
            'state' => $flow['state'], 'nonce' => $flow['nonce'], 'code_challenge_method' => 'S256',
            'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', $flow['verifier'], true)), '+/', '-_'), '='),
        ], '', '&', PHP_QUERY_RFC3986);
    }

    public function exchange(string $code, array $flow): array
    {
        $metadata = $this->discovery();
        $tokens = $this->request($metadata['token_endpoint'], [
            'grant_type' => 'authorization_code', 'code' => $code, 'code_verifier' => $flow['verifier'],
            'redirect_uri' => $this->callback(),
        ]);
        $subject = IdToken::verify($tokens['id_token'], $this->request($metadata['jwks_uri'])['keys'],
            $metadata['issuer'], $this->setting('client_id'), $flow['nonce']);
        $credentials = $this->credentials($tokens);
        $claims = $this->userInfo($credentials, $subject);
        return [$subject, $claims, $credentials];
    }

    public function refresh(array $credentials): array
    {
        if (empty($credentials['refresh'])) {
            throw new CredentialRejected();
        }
        $tokens = $this->request($this->discovery()['token_endpoint'], [
            'grant_type' => 'refresh_token', 'refresh_token' => $credentials['refresh'],
        ]);
        return $this->credentials($tokens, $credentials['refresh']);
    }

    private function credentials(array $tokens, ?string $previous = null): array
    {
        throw_unless(strcasecmp($tokens['token_type'] ?? '', 'Bearer') === 0 && is_string($tokens['access_token'] ?? null)
            && $tokens['access_token'] !== '', DomainException::class, 'Invalid token response.');
        return ['access' => $tokens['access_token'], 'refresh' => $tokens['refresh_token'] ?? $previous,
            'expires' => time() + max(0, (int) ($tokens['expires_in'] ?? 300))];
    }

    public function userInfo(array $credentials, string $subject): array
    {
        $claims = $this->request($this->discovery()['userinfo_endpoint'], bearer: $credentials['access']);
        throw_unless(($claims['sub'] ?? null) === $subject, DomainException::class, 'UserInfo subject mismatch.');
        return $claims;
    }

    public function groups(array $claims): array
    {
        $groups = $claims[$this->setting('groups_claim')] ?? null;
        throw_unless(is_array($groups) && array_is_list($groups)
            && count(array_filter($groups, fn ($g) => is_string($g) && $g !== '' && strlen($g) <= 255)) === count($groups),
            DomainException::class, 'Invalid UserInfo groups.');
        return array_values(array_unique($groups));
    }
}
