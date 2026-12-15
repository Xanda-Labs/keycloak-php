<?php

namespace Deron\Keycloak\Tests;

use Deron\Keycloak\UserImporter;
use PHPUnit\Framework\TestCase;

final class UserImporterTest extends TestCase
{
    use FakeKeycloak;

    private \PDO $db;

    protected function setUp(): void
    {
        $this->db = $this->usersDb();
        $insert = $this->db->prepare('INSERT INTO users (keycloak_id, name, email, password, email_verified_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)');
        $hash = password_hash('secret', PASSWORD_BCRYPT, ['cost' => 4]);
        $insert->execute([null, 'New Person', 'new@example.com', $hash, '2026-01-01 00:00:00', '2026-03-01 00:00:00']);
        $insert->execute([null, 'Changed Here', 'changed@example.com', $hash, null, '2026-03-01 00:00:00']);
        $insert->execute([null, 'Changed There', 'there@example.com', $hash, null, '2026-03-01 00:00:00']);
        $insert->execute(['kc-linked', 'Linked', 'linked@example.com', $hash, null, null]);
        $insert->execute([null, 'Argon', 'argon@example.com', password_hash('x', PASSWORD_ARGON2ID), null, null]);
    }

    private function keycloak(): array
    {
        $march = (new \DateTimeImmutable('2026-03-01 00:00:00', new \DateTimeZone('UTC')))->getTimestamp() * 1000;

        return [
            self::json(['access_token' => 'admin-token']),
            self::json([]),                                              // new@: not in Keycloak
            self::json(['id' => 'u1']),                                  // new@: created (empty 201 body is fine too)
            self::json([['id' => 'kc-changed']]),                        // changed@: exists
            self::json([['type' => 'password', 'createdDate' => $march - 1000]]), // older
            self::json([]),                                              // changed@: updated
            self::json([['id' => 'kc-there']]),                          // there@: exists
            self::json([['type' => 'password', 'createdDate' => $march + 1000]]), // newer
        ];
    }

    public function test_each_case_of_the_migration_rule(): void
    {
        $importer = new UserImporter($this->db, $this->config(), adminSecret: 'admin', adminUsername: 'admin', http: $this->http($this->keycloak()));

        $this->assertSame([
            ['new@example.com', 'created in Keycloak with this password'],
            ['changed@example.com', 'Keycloak password replaced with this one'],
            ['there@example.com', 'kept Keycloak password (it is newer)'],
            ['linked@example.com', 'skipped: already signs in through Keycloak'],
            ['argon@example.com', 'skipped: no bcrypt password'],
        ], $importer->run());

        $create = json_decode((string) $this->sent[2]['request']->getBody(), true);
        $this->assertSame('POST', $this->sent[2]['request']->getMethod());
        $this->assertSame(['new@example.com', 'New', 'Person', true], [$create['username'], $create['firstName'], $create['lastName'], $create['emailVerified']]);
        $secret = json_decode($create['credentials'][0]['secretData'], true);
        $this->assertTrue(password_verify('secret', $secret['value']), 'the hash is carried over unchanged');
        $this->assertSame(['algorithm' => 'bcrypt', 'hashIterations' => 4], json_decode($create['credentials'][0]['credentialData'], true));

        $replace = $this->sent[5]['request'];
        $this->assertSame(['PUT', 'http://kc.test/admin/realms/demo/users/kc-changed'], [$replace->getMethod(), (string) $replace->getUri()]);
        $this->assertSame((new \DateTimeImmutable('2026-03-01', new \DateTimeZone('UTC')))->getTimestamp() * 1000,
            json_decode((string) $replace->getBody(), true)['credentials'][0]['createdDate']);
    }

    public function test_dry_run_changes_nothing_in_keycloak(): void
    {
        $importer = new UserImporter($this->db, $this->config(), adminSecret: 'admin', adminUsername: 'admin', http: $this->http($this->keycloak()));

        $importer->run(dryRun: true);

        $methods = array_map(fn ($t) => $t['request']->getMethod(), $this->sent);
        $this->assertSame(['POST'], array_values(array_unique(array_filter($methods, fn ($m) => $m !== 'GET'))), 'only the admin login POSTs');
    }

    public function test_logs_in_with_a_service_account_client(): void
    {
        $importer = new UserImporter($this->db, $this->config(), adminClientId: 'migrator', adminSecret: 's3', http: $this->http($this->keycloak()));

        $importer->run(dryRun: true);

        parse_str((string) $this->sent[0]['request']->getBody(), $form);
        $this->assertSame('http://kc.test/realms/demo/protocol/openid-connect/token', (string) $this->sent[0]['request']->getUri());
        $this->assertSame(['grant_type' => 'client_credentials', 'client_id' => 'migrator', 'client_secret' => 's3'], $form);
    }
}
