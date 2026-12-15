<?php

namespace Deron\Keycloak\Tests;

use Deron\Keycloak\KeycloakException;
use Deron\Keycloak\TokenVerifier;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class TokenVerifierTest extends TestCase
{
    use FakeKeycloak;

    public function test_accepts_a_valid_token_and_returns_its_claims(): void
    {
        $verifier = new TokenVerifier($this->config(), $this->http([$this->jwks()]));

        $claims = $verifier->verify($this->token(), 'crm-app');

        $this->assertSame('kc-alice', $claims['sub']);
        $this->assertSame('http://kc.test/realms/demo/protocol/openid-connect/certs', (string) $this->sent[0]['request']->getUri());
    }

    public function test_accepts_an_audience_listed_among_several(): void
    {
        $verifier = new TokenVerifier($this->config(), $this->http([$this->jwks()]));

        $claims = $verifier->verify($this->token(['aud' => ['account', 'deron-api'], 'azp' => 'mobile-app']), 'deron-api');

        $this->assertSame('mobile-app', $claims['azp']);
    }

    /** @return array<string, array{array<string, mixed>, string}> */
    public static function badTokens(): array
    {
        return [
            'other audience' => [['aud' => 'helpdesk-app'], 'crm-app'],
            'other issuer' => [['iss' => 'http://evil.test/realms/demo'], 'crm-app'],
            'expired' => [['exp' => time() - 60], 'crm-app'],
        ];
    }

    #[DataProvider('badTokens')]
    public function test_rejects(array $claims, string $audience): void
    {
        $verifier = new TokenVerifier($this->config(), $this->http([$this->jwks()]));

        $this->expectException(KeycloakException::class);
        $this->expectExceptionCode(KeycloakException::INVALID_TOKEN);

        $verifier->verify($this->token($claims), $audience);
    }

    public function test_rejects_a_tampered_token(): void
    {
        $verifier = new TokenVerifier($this->config(), $this->http([$this->jwks()]));
        [$header, $payload, $signature] = explode('.', $this->token());
        $forged = rtrim(strtr(base64_encode(json_encode(['sub' => 'kc-mallory'] + json_decode(base64_decode(strtr($payload, '-_', '+/')), true))), '+/', '-_'), '=');

        $this->expectExceptionCode(KeycloakException::INVALID_TOKEN);

        $verifier->verify("{$header}.{$forged}.{$signature}", 'crm-app');
    }

    public function test_refetches_the_keys_once_when_keycloak_rotated_them(): void
    {
        $verifier = new TokenVerifier($this->config(), $this->http([$this->jwks('old'), $this->jwks('new')]));
        $verifier->verify($this->token([], 'old'), 'crm-app');

        $claims = $verifier->verify($this->token([], 'new'), 'crm-app');

        $this->assertSame('kc-alice', $claims['sub']);
        $this->assertCount(2, $this->sent);
    }

    public function test_an_unknown_key_after_refetching_is_rejected(): void
    {
        $verifier = new TokenVerifier($this->config(), $this->http([$this->jwks('a'), $this->jwks('b')]));

        $this->expectExceptionCode(KeycloakException::INVALID_TOKEN);

        $verifier->verify($this->token([], 'c'), 'crm-app');
    }
}
