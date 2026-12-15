<?php

namespace Deron\Keycloak\Tests;

use Deron\Keycloak\KeycloakException;
use Deron\Keycloak\UserLinker;
use Deron\Keycloak\UserTable;
use PHPUnit\Framework\TestCase;

final class UserLinkerTest extends TestCase
{
    use FakeKeycloak;

    private const ALICE = ['sub' => 'kc-alice', 'email' => 'alice@example.com', 'email_verified' => true, 'name' => 'Alice Admin'];

    public function test_links_an_existing_user_by_verified_email_and_keeps_their_row(): void
    {
        $db = $this->usersDb();
        $db->exec("INSERT INTO users (name, email, password) VALUES ('Old Name', 'alice@example.com', 'x')");

        $user = (new UserLinker($db))->link(self::ALICE);

        $this->assertSame(1, (int) $user['id']);
        $this->assertSame('kc-alice', $user['keycloak_id']);
        $this->assertSame('Alice Admin', $user['name']);
        $this->assertNotNull($user['email_verified_at']);
        $this->assertSame('1', (string) $db->query('SELECT COUNT(*) FROM users')->fetchColumn());
    }

    public function test_after_linking_the_keycloak_id_wins_even_if_the_email_changes(): void
    {
        $db = $this->usersDb();
        $db->exec("INSERT INTO users (keycloak_id, name, email, password) VALUES ('kc-alice', 'Alice', 'alice@example.com', 'x')");

        $user = (new UserLinker($db))->link(['email' => 'alice@new.example'] + self::ALICE);

        $this->assertSame(1, (int) $user['id']);
        $this->assertSame('alice@new.example', $user['email']);
    }

    public function test_creates_a_new_user_with_an_unusable_password(): void
    {
        $db = $this->usersDb();

        $user = (new UserLinker($db))->link(['name' => '', 'preferred_username' => 'dave'] + ['sub' => 'kc-dave', 'email' => 'dave@example.com'] + self::ALICE);

        $this->assertSame('dave', $user['name']);
        $this->assertSame('bcrypt', password_get_info($user['password'])['algoName']);
        $this->assertNotNull($user['created_at']);
    }

    public function test_refuses_an_unverified_email(): void
    {
        $db = $this->usersDb();
        $db->exec("INSERT INTO users (name, email, password) VALUES ('Alice', 'alice@example.com', 'x')");

        $this->expectExceptionCode(KeycloakException::UNVERIFIED_EMAIL);

        (new UserLinker($db))->link(['email_verified' => false] + self::ALICE);
    }

    public function test_works_with_a_table_without_verification_or_timestamps(): void
    {
        $db = new \PDO('sqlite::memory:');
        $db->exec('CREATE TABLE members (member_id INTEGER PRIMARY KEY, kc_sub TEXT UNIQUE, full_name TEXT, mail TEXT, pass TEXT)');
        $table = new UserTable('members', 'member_id', 'kc_sub', 'mail', 'full_name', 'pass', null, null, null);

        $user = (new UserLinker($db, $table))->link(self::ALICE);

        $this->assertSame('kc-alice', $user['kc_sub']);
        $this->assertSame('Alice Admin', $user['full_name']);
    }

    public function test_rejects_unsafe_column_names(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        new UserTable('users; DROP TABLE users');
    }
}
