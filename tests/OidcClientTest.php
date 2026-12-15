<?php

namespace Deron\Keycloak\Tests;

use Deron\Keycloak\KeycloakConfig;
use Deron\Keycloak\KeycloakException;
use Deron\Keycloak\OidcClient;
use Deron\Keycloak\TokenVerifier;
use PHPUnit\Framework\TestCase;

final class OidcClientTest extends TestCase
{
    use FakeKeycloak;

    public function test_authorization_url_uses_pkce_and_a_fresh_state(): void
    {
        $oidc = new OidcClient($this->config(), new TokenVerifier($this->config(), $this->http([])));

        $a = $oidc->authorizationUrl(['kc_action' => 'UPDATE_PASSWORD']);
        $b = $oidc->authorizationUrl();
        parse_str(parse_url($a['url'], PHP_URL_QUERY), $query);

        $this->assertStringStartsWith('http://kc.test/realms/demo/protocol/openid-connect/auth?', $a['url']);
        $this->assertSame('S256', $query['code_challenge_method']);
        $this->assertSame(rtrim(strtr(base64_encode(hash('sha256', $a['verifier'], true)), '+/', '-_'), '='), $query['code_challenge']);
        $this->assertSame($a['state'], $query['state']);
        $this->assertSame('UPDATE_PASSWORD', $query['kc_action']);
        $this->assertSame('http://crm.test/callback', $query['redirect_uri']);
        $this->assertNotSame($a['state'], $b['state']);
    }

    public function test_browser_is_sent_to_the_public_url_while_php_uses_the_internal_one(): void
    {
        $config = new KeycloakConfig('http://keycloak:8080', 'demo', 'crm-app', 's', 'http://crm.test/cb', 'http://localhost:8080');
        $oidc = new OidcClient($config, new TokenVerifier($config, $this->http([])));

        $this->assertStringStartsWith('http://localhost:8080/realms/demo/', $oidc->authorizationUrl()['url']);
        $this->assertSame('http://keycloak:8080/realms/demo/protocol/openid-connect/token', $config->endpoint('token'));
        $this->assertSame('http://localhost:8080/realms/demo', $config->issuer());
    }

    public function test_exchange_trades_the_code_and_verifies_the_id_token(): void
    {
        $idToken = $this->token();
        $http = $this->http([self::json(['id_token' => $idToken, 'access_token' => 'at', 'refresh_token' => 'rt']), $this->jwks()]);
        $oidc = new OidcClient($this->config(), new TokenVerifier($this->config(), $http), $http);

        $result = $oidc->exchange(['state' => 's1', 'code' => 'c1'], ['state' => 's1', 'verifier' => 'v1']);

        $this->assertSame('kc-alice', $result['claims']['sub']);
        $this->assertSame($idToken, $result['id_token']);
        parse_str((string) $this->sent[0]['request']->getBody(), $form);
        $this->assertSame(['grant_type' => 'authorization_code', 'code' => 'c1', 'redirect_uri' => 'http://crm.test/callback',
            'client_id' => 'crm-app', 'client_secret' => 'secret', 'code_verifier' => 'v1'], $form);
    }

    public function test_exchange_rejects_a_state_that_does_not_match(): void
    {
        $oidc = new OidcClient($this->config(), new TokenVerifier($this->config(), $this->http([])), $this->http([]));

        $this->expectExceptionCode(KeycloakException::INVALID_STATE);

        $oidc->exchange(['state' => 'other', 'code' => 'c1'], ['state' => 's1', 'verifier' => 'v1']);
    }

    public function test_exchange_without_a_pending_login_is_an_invalid_state(): void
    {
        $oidc = new OidcClient($this->config(), new TokenVerifier($this->config(), $this->http([])), $this->http([]));

        $this->expectExceptionCode(KeycloakException::INVALID_STATE);

        $oidc->exchange(['state' => 's1', 'code' => 'c1'], null);
    }

    public function test_exchange_reports_a_keycloak_error(): void
    {
        $oidc = new OidcClient($this->config(), new TokenVerifier($this->config(), $this->http([])), $this->http([]));

        $this->expectExceptionCode(KeycloakException::LOGIN_FAILED);

        $oidc->exchange(['state' => 's1', 'error' => 'access_denied'], ['state' => 's1', 'verifier' => 'v1']);
    }

    public function test_logout_url_carries_the_id_token_hint(): void
    {
        $oidc = new OidcClient($this->config(), new TokenVerifier($this->config(), $this->http([])));

        $this->assertSame(
            'http://kc.test/realms/demo/protocol/openid-connect/logout?client_id=crm-app&post_logout_redirect_uri=http%3A%2F%2Fcrm.test&id_token_hint=idt',
            $oidc->logoutUrl('idt', 'http://crm.test'),
        );
    }
}
