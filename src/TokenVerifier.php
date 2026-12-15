<?php

namespace Deron\Keycloak;

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use GuzzleHttp\Client;
use GuzzleHttp\ClientInterface;
use Psr\SimpleCache\CacheInterface;

/**
 * Checks a token Keycloak signed: an id_token after login, or a bearer access token
 * that a mobile app sends to an API. Signature (realm JWKS), expiry, issuer and audience.
 */
final class TokenVerifier
{
    private const CACHE_KEY = 'deron_keycloak_jwks';

    /** @var array<string, mixed>|null */
    private ?array $jwks = null;

    /**
     * Without a cache the realm keys are fetched once per PHP request that checks a token.
     * Pass a PSR-16 cache (Laravel's cache store, for example) to fetch them once an hour.
     */
    public function __construct(
        private readonly KeycloakConfig $config,
        private readonly ClientInterface $http = new Client(['timeout' => 5]),
        private readonly ?CacheInterface $cache = null,
    ) {
    }

    /**
     * @return array<string, mixed> the token's claims
     *
     * @throws KeycloakException INVALID_TOKEN
     */
    public function verify(string $token, string $audience): array
    {
        $claims = $this->decode($token);

        if (($claims['iss'] ?? null) !== $this->config->issuer()) {
            throw new KeycloakException('Token issuer is not '.$this->config->issuer(), KeycloakException::INVALID_TOKEN);
        }

        if (! in_array($audience, (array) ($claims['aud'] ?? []), true) && ($claims['azp'] ?? null) !== $audience) {
            throw new KeycloakException("Token is not meant for {$audience}", KeycloakException::INVALID_TOKEN);
        }

        return $claims;
    }

    /** @return array<string, mixed> */
    private function decode(string $token): array
    {
        $refresh = false;

        while (true) {
            try {
                return json_decode(json_encode(JWT::decode($token, $this->keys($refresh))), true);
            } catch (\UnexpectedValueException $e) {
                // Unknown key id: Keycloak rotated its keys since they were cached. Fetch them once more.
                if (! $refresh && str_contains($e->getMessage(), '"kid"')) {
                    $refresh = true;

                    continue;
                }
                throw new KeycloakException('Invalid token: '.$e->getMessage(), KeycloakException::INVALID_TOKEN, $e);
            } catch (\DomainException|\InvalidArgumentException $e) {
                throw new KeycloakException('Invalid token: '.$e->getMessage(), KeycloakException::INVALID_TOKEN, $e);
            }
        }
    }

    /** @return array<string, \Firebase\JWT\Key> */
    private function keys(bool $refresh): array
    {
        if (! $refresh) {
            $this->jwks ??= $this->cache?->get(self::CACHE_KEY);
        }

        if ($refresh || $this->jwks === null) {
            $this->jwks = json_decode((string) $this->http->request('GET', $this->config->endpoint('certs'))->getBody(), true);
            $this->cache?->set(self::CACHE_KEY, $this->jwks, 3600);
        }

        // Keycloak also lists its encryption key (use=enc, RSA-OAEP); only signing keys verify tokens.
        $signing = array_values(array_filter($this->jwks['keys'] ?? [], fn (array $k) => ($k['use'] ?? 'sig') === 'sig'));

        return JWK::parseKeySet(['keys' => $signing], 'RS256');
    }
}
