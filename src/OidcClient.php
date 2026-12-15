<?php

namespace Deron\Keycloak;

use GuzzleHttp\Client;
use GuzzleHttp\ClientInterface;
use GuzzleHttp\Exception\GuzzleException;

/**
 * The OpenID Connect authorization code flow with PKCE, for browser logins.
 *
 * It keeps no state itself: authorizationUrl() returns the state and PKCE verifier,
 * the caller keeps them in its session, and passes them back to exchange().
 */
final class OidcClient
{
    public function __construct(
        private readonly KeycloakConfig $config,
        private readonly TokenVerifier $verifier,
        private readonly ClientInterface $http = new Client(['timeout' => 10]),
    ) {
    }

    /**
     * Where to send the browser. Keep 'state' and 'verifier' in the session for exchange().
     *
     * @param  array<string, string>  $extra  more query parameters, e.g. ['kc_action' => 'UPDATE_PASSWORD']
     * @return array{url: string, state: string, verifier: string}
     */
    public function authorizationUrl(array $extra = [], ?string $redirectUri = null): array
    {
        $state = bin2hex(random_bytes(20));
        $verifier = self::base64url(random_bytes(32));

        $query = [
            'client_id' => $this->config->clientId,
            'redirect_uri' => $redirectUri ?? $this->config->redirectUri,
            'response_type' => 'code',
            'scope' => 'openid profile email',
            'state' => $state,
            'code_challenge' => self::base64url(hash('sha256', $verifier, true)),
            'code_challenge_method' => 'S256',
        ] + $extra;

        return [
            'url' => $this->config->browserEndpoint('auth').'?'.http_build_query($query),
            'state' => $state,
            'verifier' => $verifier,
        ];
    }

    /**
     * Handle Keycloak's redirect back: check the state, trade the code for tokens and
     * verify the id_token.
     *
     * @param  array<string, mixed>  $query  the callback's query parameters
     * @param  array{state?: string, verifier?: string}|null  $pending  what authorizationUrl() returned, from the session
     * @return array{claims: array<string, mixed>, id_token: string, access_token: string, refresh_token: ?string}
     *
     * @throws KeycloakException INVALID_STATE (start the login again), LOGIN_FAILED or INVALID_TOKEN
     */
    public function exchange(array $query, ?array $pending, ?string $redirectUri = null): array
    {
        if (! isset($pending['state'], $pending['verifier'], $query['state'])
            || ! hash_equals($pending['state'], (string) $query['state'])) {
            throw new KeycloakException('The login state does not match; start the login again.', KeycloakException::INVALID_STATE);
        }

        if (isset($query['error']) || ! isset($query['code'])) {
            throw new KeycloakException('Keycloak login failed: '.($query['error_description'] ?? $query['error'] ?? 'no code'), KeycloakException::LOGIN_FAILED);
        }

        try {
            $response = $this->http->request('POST', $this->config->endpoint('token'), ['form_params' => array_filter([
                'grant_type' => 'authorization_code',
                'code' => (string) $query['code'],
                'redirect_uri' => $redirectUri ?? $this->config->redirectUri,
                'client_id' => $this->config->clientId,
                'client_secret' => $this->config->clientSecret,
                'code_verifier' => $pending['verifier'],
            ], fn ($v) => $v !== null)]);
        } catch (GuzzleException $e) {
            throw new KeycloakException('Keycloak token request failed: '.$e->getMessage(), KeycloakException::LOGIN_FAILED, $e);
        }

        $tokens = json_decode((string) $response->getBody(), true);

        if (! isset($tokens['id_token'], $tokens['access_token'])) {
            throw new KeycloakException('Keycloak returned no id_token.', KeycloakException::LOGIN_FAILED);
        }

        return [
            'claims' => $this->verifier->verify($tokens['id_token'], $this->config->clientId),
            'id_token' => $tokens['id_token'],
            'access_token' => $tokens['access_token'],
            'refresh_token' => $tokens['refresh_token'] ?? null,
        ];
    }

    /**
     * RP-initiated logout. With the id_token Keycloak ends its session without asking.
     * $postLogoutRedirectUri must be allowed in the client's post-logout redirect URIs.
     */
    public function logoutUrl(?string $idToken, string $postLogoutRedirectUri): string
    {
        return $this->config->browserEndpoint('logout').'?'.http_build_query(array_filter([
            'client_id' => $this->config->clientId,
            'post_logout_redirect_uri' => $postLogoutRedirectUri,
            'id_token_hint' => $idToken,
        ]));
    }

    private static function base64url(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }
}
