# deron/keycloak-php

This is the framework-free core under the Laravel and CodeIgniter packages. Use it directly in any other PHP app. It depends only on Guzzle, `firebase/php-jwt` and PDO.

| Class | What it does |
|---|---|
| `KeycloakConfig` | Realm URL, client and redirect URI. Set `publicBaseUrl` when PHP and the browser reach Keycloak at different addresses. |
| `OidcClient` | `authorizationUrl()` returns `{url, state, verifier}`; keep `state` and `verifier` in your session. `exchange($_GET, $pending)` checks the state, trades the code with PKCE and verifies the id_token. `logoutUrl($idToken, $returnTo)`. |
| `TokenVerifier` | Checks a token against the realm's keys: signature, expiry, issuer and audience. It refetches the keys once after Keycloak rotates them. Pass a PSR-16 cache to keep the keys between requests. |
| `UserLinker` | The linking rule (by `keycloak_id`, else by verified email, else a new user), over PDO |
| `UserImporter` | Copies users into Keycloak with their bcrypt hashes (the import rule), over PDO |
| `UserTable` | Table and column names for the two above. The defaults match Laravel; set a column to `null` if your table doesn't have it. |
| `CodeIgniterPdo`, `CallbackCache` | A PDO connection from a CodeIgniter database group, and a PSR-16 wrapper over get/set callbacks |

Errors are `KeycloakException` with a code: `INVALID_STATE` (start the login again), `UNVERIFIED_EMAIL` (403), `INVALID_TOKEN` or `LOGIN_FAILED` (401).

```php
$config = new KeycloakConfig('http://localhost:8080', 'demo', 'my-app', getenv('KEYCLOAK_CLIENT_SECRET'), 'http://my-app.localhost/callback.php');
$oidc = new OidcClient($config, new TokenVerifier($config));

// login.php
$login = $oidc->authorizationUrl();
$_SESSION['keycloak'] = ['state' => $login['state'], 'verifier' => $login['verifier']];
header('Location: '.$login['url']);

// callback.php
$result = $oidc->exchange($_GET, $_SESSION['keycloak'] ?? null);
$user = (new UserLinker($pdo))->link($result['claims']);
session_regenerate_id(true);
$_SESSION['user_id'] = $user['id'];
$_SESSION['id_token'] = $result['id_token'];
```

Tests: `composer install && composer test`.
