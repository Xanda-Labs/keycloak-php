<?php

namespace Deron\Keycloak;

/**
 * Where the realm is and who this app is to it.
 *
 * $baseUrl must be reachable from the PHP server. The browser is sent to the same
 * address, unless $publicBaseUrl is set (e.g. PHP talks to http://keycloak:8080 inside
 * Docker while the browser uses http://localhost:8080). Tokens are checked against
 * $issuer, which defaults to the browser-facing realm URL, because that is what
 * Keycloak writes into them.
 */
final class KeycloakConfig
{
    public function __construct(
        public readonly string $baseUrl,
        public readonly string $realm,
        public readonly string $clientId,
        #[\SensitiveParameter] public readonly ?string $clientSecret = null,
        public readonly ?string $redirectUri = null,
        public readonly ?string $publicBaseUrl = null,
        private readonly ?string $issuer = null,
    ) {
    }

    public function issuer(): string
    {
        return $this->issuer ?? rtrim($this->publicBaseUrl ?? $this->baseUrl, '/').'/realms/'.$this->realm;
    }

    /** An endpoint the PHP server calls, e.g. "token" or "certs". */
    public function endpoint(string $name): string
    {
        return rtrim($this->baseUrl, '/').'/realms/'.$this->realm.'/protocol/openid-connect/'.$name;
    }

    /** An endpoint the browser is sent to, e.g. "auth" or "logout". */
    public function browserEndpoint(string $name): string
    {
        return rtrim($this->publicBaseUrl ?? $this->baseUrl, '/').'/realms/'.$this->realm.'/protocol/openid-connect/'.$name;
    }

    public function adminUrl(): string
    {
        return rtrim($this->baseUrl, '/').'/admin/realms/'.$this->realm.'/';
    }
}
