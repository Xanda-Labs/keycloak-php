<?php

namespace Deron\Keycloak\Tests;

use Deron\Keycloak\KeycloakConfig;
use Firebase\JWT\JWT;
use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;

/** A throwaway signing key and a Guzzle client that answers like Keycloak. */
trait FakeKeycloak
{
    private static ?\OpenSSLAsymmetricKey $key = null;

    /** @var list<array{request: \Psr\Http\Message\RequestInterface}> */
    private array $sent = [];

    private function config(): KeycloakConfig
    {
        return new KeycloakConfig('http://kc.test', 'demo', 'crm-app', 'secret', 'http://crm.test/callback');
    }

    private static function key(): \OpenSSLAsymmetricKey
    {
        return self::$key ??= openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    }

    private function jwks(string $kid = 'k1'): Response
    {
        $rsa = openssl_pkey_get_details(self::key())['rsa'];
        $b64 = fn (string $v) => rtrim(strtr(base64_encode($v), '+/', '-_'), '=');

        return new Response(200, [], json_encode(['keys' => [
            ['kid' => 'enc', 'kty' => 'RSA', 'alg' => 'RSA-OAEP', 'use' => 'enc', 'n' => $b64($rsa['n']), 'e' => $b64($rsa['e'])],
            ['kid' => $kid, 'kty' => 'RSA', 'alg' => 'RS256', 'use' => 'sig', 'n' => $b64($rsa['n']), 'e' => $b64($rsa['e'])],
        ]]));
    }

    /** @param array<string, mixed> $claims */
    private function token(array $claims = [], string $kid = 'k1'): string
    {
        return JWT::encode($claims + [
            'iss' => 'http://kc.test/realms/demo',
            'aud' => 'crm-app',
            'sub' => 'kc-alice',
            'email' => 'alice@example.com',
            'email_verified' => true,
            'name' => 'Alice Admin',
            'exp' => time() + 300,
            'iat' => time(),
        ], self::key(), 'RS256', $kid);
    }

    /** @param list<Response|\Throwable> $responses */
    private function http(array $responses): Client
    {
        $stack = HandlerStack::create(new MockHandler($responses));
        $stack->push(Middleware::history($this->sent));

        return new Client(['handler' => $stack]);
    }

    private static function json(mixed $body, int $status = 200): Response
    {
        return new Response($status, ['Content-Type' => 'application/json'], json_encode($body));
    }

    private function usersDb(): \PDO
    {
        $db = new \PDO('sqlite::memory:');
        $db->exec('CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            keycloak_id TEXT UNIQUE NULL,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL,
            email_verified_at TEXT NULL,
            created_at TEXT NULL,
            updated_at TEXT NULL
        )');

        return $db;
    }
}
