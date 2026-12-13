<?php

declare(strict_types=1);

namespace Oidc;

use DomainException;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use Lcobucci\JWT\Token\Parser;
use Lcobucci\JWT\UnencryptedToken;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use phpseclib3\Crypt\RSA;
use phpseclib3\Math\BigInteger;
use DateTimeImmutable;

final class IdToken
{
    /** Verify an authorization-code ID token using the Panel's own JWT and RSA libraries. */
    public static function verify(string $jwt, array $keys, string $issuer, string $client, string $nonce): string
    {
        $token = (new Parser(new JoseEncoder()))->parse($jwt);
        if (!$token instanceof UnencryptedToken || $token->headers()->get('alg') !== 'RS256'
            || $token->headers()->has('crit')) {
            throw new DomainException('Unsupported token header.');
        }
        $kid = $token->headers()->get('kid');
        $matches = array_values(array_filter($keys, static fn ($key) => is_array($key)
            && is_string($kid) && $kid !== '' && ($key['kid'] ?? null) === $kid
            && ($key['kty'] ?? null) === 'RSA' && ($key['use'] ?? 'sig') === 'sig'
            && ($key['alg'] ?? 'RS256') === 'RS256' && in_array('verify', $key['key_ops'] ?? ['verify'], true)));
        if (count($matches) !== 1) {
            throw new DomainException('Unknown signing key.');
        }
        $integer = static function (mixed $encoded): BigInteger {
            if (!is_string($encoded) || !preg_match('/^[A-Za-z0-9_-]+$/D', $encoded)
                || ($bytes = base64_decode(strtr($encoded, '-_', '+/'), true)) === false) {
                throw new DomainException('Invalid RSA key.');
            }
            return new BigInteger($bytes, 256);
        };
        $key = RSA::loadPublicKeyFormat('Raw', [
            'n' => $integer($matches[0]['n'] ?? null), 'e' => $integer($matches[0]['e'] ?? null),
        ]);
        if ($key->getLength() < 2048) {
            throw new DomainException('RSA key too short.');
        }
        (new SignedWith(new Sha256(), InMemory::plainText($key->toString('PKCS8'))))->assert($token);
        $claims = $token->claims();
        $now = time();
        $iat = $claims->get('iat');
        $expiry = $claims->get('exp');
        $nbf = $claims->get('nbf');
        $aud = $claims->get('aud');
        $subject = $claims->get('sub');
        if ($claims->get('iss') !== $issuer || !is_array($aud) || !in_array($client, $aud, true)
            || ((count($aud) > 1 || $claims->has('azp')) && $claims->get('azp') !== $client)
            || !$iat instanceof DateTimeImmutable || $iat->getTimestamp() > $now + 30
            || !$expiry instanceof DateTimeImmutable || $expiry->getTimestamp() <= $now
            || ($nbf !== null && (!$nbf instanceof DateTimeImmutable || $nbf->getTimestamp() > $now + 30))
            || !is_string($subject) || $subject === '' || strlen($subject) > 255
            || !is_string($claims->get('nonce')) || !hash_equals($nonce, $claims->get('nonce'))) {
            throw new DomainException('Invalid identity token.');
        }
        return $subject;
    }
}
