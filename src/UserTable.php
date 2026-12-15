<?php

namespace Deron\Keycloak;

/**
 * The app's users table. The defaults match Laravel; set a column to null if the app
 * doesn't have it (e.g. no email_verified_at, or no timestamps).
 */
final class UserTable
{
    public function __construct(
        public readonly string $table = 'users',
        public readonly string $id = 'id',
        public readonly string $keycloakId = 'keycloak_id',
        public readonly string $email = 'email',
        public readonly string $name = 'name',
        public readonly string $password = 'password',
        public readonly ?string $emailVerifiedAt = 'email_verified_at',
        public readonly ?string $createdAt = 'created_at',
        public readonly ?string $updatedAt = 'updated_at',
    ) {
        foreach (get_object_vars($this) as $identifier) {
            if ($identifier !== null && ! preg_match('/^\w+$/', $identifier)) {
                throw new \InvalidArgumentException("Not a valid table or column name: {$identifier}");
            }
        }
    }

    /** Dates are written as 'Y-m-d H:i:s' in UTC, like Laravel with the default timezone. */
    public static function now(): string
    {
        return gmdate('Y-m-d H:i:s');
    }
}
