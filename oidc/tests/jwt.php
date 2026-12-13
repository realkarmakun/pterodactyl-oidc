<?php

declare(strict_types=1);

require '/app/vendor/autoload.php';
require dirname(__DIR__).'/src/IdToken.php';

use Oidc\IdToken;

function encode(string $bytes): string {
    return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
}

$key = openssl_pkey_new(['private_key_bits' => 2048]);
$rsa = openssl_pkey_get_details($key)['rsa'];
$keys = [['kty' => 'RSA', 'kid' => 'test', 'n' => encode($rsa['n']), 'e' => encode($rsa['e'])]];
$base = ['iss' => 'https://issuer.example', 'sub' => '123', 'aud' => 'panel', 'nonce' => 'nonce',
    'iat' => time(), 'exp' => time() + 300];
function signed(array $claims, $key): string {
    $data = encode(json_encode(['alg' => 'RS256', 'kid' => 'test'])).'.'.encode(json_encode($claims));
    openssl_sign($data, $signature, $key, OPENSSL_ALGO_SHA256);
    return $data.'.'.encode($signature);
}
$verify = fn ($token) => IdToken::verify($token, $keys, $base['iss'], 'panel', 'nonce');
if ($verify(signed($base, $key)) !== '123') {
    throw new Exception('Valid signature rejected');
}
foreach ([['iss' => 'other'], ['aud' => 'other'], ['aud' => ['panel','other']], ['exp' => time()-1],
          ['iat' => time()+120], ['sub' => ''], ['nonce' => 'other'], ['nbf' => time()+120]] as $change) {
    try { $verify(signed(array_replace($base, $change), $key)); }
    catch (Throwable) { continue; }
    throw new Exception('Accepted invalid '.key($change));
}
try { $verify(signed($base, openssl_pkey_new(['private_key_bits' => 2048]))); }
catch (Lcobucci\JWT\Validation\ConstraintViolation) { echo "JWT validation passed\n"; return; }
throw new Exception('Accepted wrong signing key');
