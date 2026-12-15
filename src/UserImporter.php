<?php

namespace Deron\Keycloak;

use GuzzleHttp\Client;
use GuzzleHttp\ClientInterface;

/**
 * Copies the app's users into Keycloak with their existing password hashes, so people
 * keep their passwords after the move. Keycloak checks the bcrypt hashes with the
 * "bcrypt" provider in keycloak/providers, and re-hashes each one at the next sign-in.
 *
 * Run it right after deploying the Keycloak version of an app, before people sign in
 * through Keycloak. For each user:
 *
 *   - already linked (keycloak_id set)          → skipped: Keycloak owns the password now
 *   - not in Keycloak                           → created, with name, email, verified flag and hash
 *   - in Keycloak, app record changed later     → Keycloak's password replaced with the app's hash
 *   - in Keycloak, Keycloak's password is newer → kept
 *
 * "Changed later" compares the row's updated_at with the date of Keycloak's password,
 * and Keycloak's date is set to the row's date, so a second app compares against the first.
 */
final class UserImporter
{
    private ?string $token = null;

    /**
     * Admin login: a service-account client with the realm-management "manage-users" role
     * ($adminClientId + $adminSecret, recommended), or a master-realm admin user
     * ($adminUsername + $adminSecret, as in this demo).
     */
    public function __construct(
        private readonly \PDO $db,
        private readonly KeycloakConfig $config,
        private readonly ?string $adminClientId = null,
        #[\SensitiveParameter] private readonly ?string $adminSecret = null,
        private readonly ?string $adminUsername = null,
        private readonly UserTable $users = new UserTable(),
        private readonly ClientInterface $http = new Client(['timeout' => 10]),
    ) {
        $this->db->setAttribute(\PDO::ATTR_ERRMODE, \PDO::ERRMODE_EXCEPTION);
    }

    /**
     * @return list<array{0: string, 1: string}> [email, what happened] per user
     */
    public function run(bool $dryRun = false): array
    {
        $u = $this->users;
        $rows = [];

        foreach ($this->db->query("SELECT * FROM {$u->table} ORDER BY {$u->id}", \PDO::FETCH_ASSOC) as $user) {
            $rows[] = [(string) $user[$u->email], $this->importUser($user, $dryRun)];
        }

        return $rows;
    }

    /** @param array<string, mixed> $user */
    private function importUser(array $user, bool $dryRun): string
    {
        $u = $this->users;

        if (($user[$u->keycloakId] ?? null) !== null) {
            return 'skipped: already signs in through Keycloak';
        }

        $hash = (string) ($user[$u->password] ?? '');

        // PHP writes $2y$, Node's bcrypt $2b$; the Keycloak provider accepts both.
        if (password_get_info($hash)['algoName'] !== 'bcrypt') {
            return 'skipped: no bcrypt password';
        }

        $changedAt = $this->timestampMs($user[$u->updatedAt ?? ''] ?? $user[$u->createdAt ?? ''] ?? null);
        $credential = self::passwordCredential($hash, $changedAt);

        $existing = $this->admin('GET', 'users', ['query' => ['email' => $user[$u->email], 'exact' => 'true']])[0] ?? null;

        if ($existing === null) {
            [$firstName, $lastName] = array_pad(explode(' ', trim((string) ($user[$u->name] ?? '')), 2), 2, '');

            if (! $dryRun) {
                $this->admin('POST', 'users', ['json' => [
                    'username' => strtolower((string) $user[$u->email]),
                    'email' => $user[$u->email],
                    'firstName' => $firstName,
                    'lastName' => $lastName,
                    'enabled' => true,
                    'emailVerified' => $u->emailVerifiedAt !== null && ($user[$u->emailVerifiedAt] ?? null) !== null,
                    'credentials' => [$credential],
                ]]);
            }

            return 'created in Keycloak with this password';
        }

        $keycloakPassword = null;
        foreach ($this->admin('GET', "users/{$existing['id']}/credentials") as $c) {
            if (($c['type'] ?? null) === 'password') {
                $keycloakPassword = $c;
                break;
            }
        }

        if ($keycloakPassword !== null && ($keycloakPassword['createdDate'] ?? 0) >= $changedAt) {
            return 'kept Keycloak password (it is newer)';
        }

        if (! $dryRun) {
            $this->admin('PUT', "users/{$existing['id']}", ['json' => ['credentials' => [$credential]]]);
        }

        return 'Keycloak password replaced with this one';
    }

    /**
     * A Keycloak password credential that holds the bcrypt hash as it is.
     *
     * @return array<string, mixed>
     */
    public static function passwordCredential(string $hash, int $changedAtMs): array
    {
        return [
            'type' => 'password',
            'createdDate' => $changedAtMs,
            'credentialData' => json_encode([
                'algorithm' => 'bcrypt',
                'hashIterations' => password_get_info($hash)['options']['cost'] ?? 12,
            ]),
            'secretData' => json_encode(['value' => $hash, 'salt' => '']),
        ];
    }

    /** Stored dates without a timezone are read as UTC. */
    private function timestampMs(mixed $value): int
    {
        if ($value === null || $value === '') {
            return (int) floor(microtime(true) * 1000);
        }

        if (is_numeric($value)) { // unix seconds
            return (int) $value * 1000;
        }

        return (int) (new \DateTimeImmutable((string) $value, new \DateTimeZone('UTC')))->format('Uv');
    }

    /** @return array<mixed> */
    private function admin(string $method, string $path, array $options = []): array
    {
        $response = $this->http->request($method, $this->config->adminUrl().$path, $options + [
            'headers' => ['Authorization' => 'Bearer '.$this->token(), 'Accept' => 'application/json'],
        ]);

        return json_decode((string) $response->getBody(), true) ?? [];
    }

    private function token(): string
    {
        if ($this->token !== null) {
            return $this->token;
        }

        $base = rtrim($this->config->baseUrl, '/');

        $form = $this->adminUsername !== null
            ? ['url' => "{$base}/realms/master/protocol/openid-connect/token",
                'params' => ['grant_type' => 'password', 'client_id' => 'admin-cli', 'username' => $this->adminUsername, 'password' => $this->adminSecret]]
            : ['url' => $this->config->endpoint('token'),
                'params' => ['grant_type' => 'client_credentials', 'client_id' => $this->adminClientId, 'client_secret' => $this->adminSecret]];

        $body = json_decode((string) $this->http->request('POST', $form['url'], ['form_params' => $form['params']])->getBody(), true);

        return $this->token = (string) ($body['access_token'] ?? throw new KeycloakException('Keycloak admin login failed.', KeycloakException::LOGIN_FAILED));
    }
}
