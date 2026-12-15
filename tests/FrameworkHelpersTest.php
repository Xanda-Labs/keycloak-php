<?php

namespace Deron\Keycloak\Tests;

use Deron\Keycloak\CallbackCache;
use Deron\Keycloak\CodeIgniterPdo;
use Deron\Keycloak\TokenVerifier;
use PHPUnit\Framework\TestCase;

final class FrameworkHelpersTest extends TestCase
{
    use FakeKeycloak;

    public function test_codeigniter_sqlite_group_becomes_a_pdo_connection(): void
    {
        $file = tempnam(sys_get_temp_dir(), 'ci');

        $pdo = CodeIgniterPdo::connect(['DBDriver' => 'SQLite3', 'database' => $file]);
        $pdo->exec('CREATE TABLE t (x)');

        $this->assertSame('sqlite', $pdo->getAttribute(\PDO::ATTR_DRIVER_NAME));
        unlink($file);
    }

    public function test_unknown_driver_is_refused(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        CodeIgniterPdo::connect(['dbdriver' => 'oci8']);
    }

    public function test_callback_cache_keeps_the_realm_keys_between_verifiers(): void
    {
        $store = [];
        $cache = new CallbackCache(
            function ($k) use (&$store) { return $store[$k] ?? null; },
            function ($k, $v) use (&$store) { $store[$k] = $v; return true; },
        );
        $http = $this->http([$this->jwks()]);

        (new TokenVerifier($this->config(), $http, $cache))->verify($this->token(), 'crm-app');
        (new TokenVerifier($this->config(), $http, $cache))->verify($this->token(), 'crm-app');

        $this->assertCount(1, $this->sent);
    }
}
