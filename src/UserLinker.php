<?php

namespace Deron\Keycloak;

/**
 * Finds the app's own user for a Keycloak login, so existing rows (and the foreign keys
 * pointing at them) are kept rather than replaced:
 *
 *   1. the user whose keycloak_id is the token's sub, else
 *   2. the user with the same email, only if Keycloak has verified it, else
 *   3. a new user.
 *
 * Name and email are copied from Keycloak every time: Keycloak is the source of truth.
 */
final class UserLinker
{
    public function __construct(
        private readonly \PDO $db,
        private readonly UserTable $users = new UserTable(),
    ) {
        $this->db->setAttribute(\PDO::ATTR_ERRMODE, \PDO::ERRMODE_EXCEPTION);
    }

    /**
     * @param  array<string, mixed>  $claims  id_token or access token claims
     * @return array<string, mixed> the user row after linking
     *
     * @throws KeycloakException UNVERIFIED_EMAIL
     */
    public function link(array $claims): array
    {
        $u = $this->users;
        $sub = (string) ($claims['sub'] ?? '');
        $email = (string) ($claims['email'] ?? '');

        // The email is only trusted for linking accounts once Keycloak has verified it.
        if ($sub === '' || $email === '' || ! ($claims['email_verified'] ?? false)) {
            throw new KeycloakException('Your Keycloak email address is not verified.', KeycloakException::UNVERIFIED_EMAIL);
        }

        $user = $this->find($u->keycloakId, $sub) ?? $this->find($u->email, $email);
        $now = UserTable::now();

        $values = [
            $u->keycloakId => $sub,
            $u->name => (string) ($claims['name'] ?? '') ?: (string) ($claims['preferred_username'] ?? $email),
            $u->email => $email,
        ];
        if ($u->emailVerifiedAt !== null && ($user[$u->emailVerifiedAt] ?? null) === null) {
            $values[$u->emailVerifiedAt] = $now;
        }

        if ($user === null) {
            // A password column is usually NOT NULL; store a random hash nobody knows.
            $values[$u->password] = password_hash(bin2hex(random_bytes(20)), PASSWORD_BCRYPT);
            foreach ([$u->createdAt, $u->updatedAt] as $column) {
                if ($column !== null) {
                    $values[$column] = $now;
                }
            }
            $columns = array_keys($values);
            $this->db->prepare(sprintf('INSERT INTO %s (%s) VALUES (%s)', $u->table, implode(', ', $columns), implode(', ', array_fill(0, count($columns), '?'))))
                ->execute(array_values($values));
        } else {
            $changed = array_filter($values, fn ($v, $k) => (string) ($user[$k] ?? '') !== (string) $v, ARRAY_FILTER_USE_BOTH);
            if ($changed !== []) {
                if ($u->updatedAt !== null) {
                    $changed[$u->updatedAt] = $now;
                }
                $set = implode(', ', array_map(fn ($c) => "{$c} = ?", array_keys($changed)));
                $this->db->prepare("UPDATE {$u->table} SET {$set} WHERE {$u->id} = ?")
                    ->execute([...array_values($changed), $user[$u->id]]);
            }
        }

        return $this->find($u->keycloakId, $sub);
    }

    /** @return array<string, mixed>|null */
    private function find(string $column, string $value): ?array
    {
        $statement = $this->db->prepare("SELECT * FROM {$this->users->table} WHERE {$column} = ? LIMIT 1");
        $statement->execute([$value]);

        return $statement->fetch(\PDO::FETCH_ASSOC) ?: null;
    }
}
