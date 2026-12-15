<?php

namespace Deron\Keycloak;

/**
 * A PDO connection from a CodeIgniter database group (CI3 application/config/database.php
 * or CI4 Config\Database). CodeIgniter's own drivers (MySQLi, SQLite3, Postgre) aren't PDO,
 * so UserLinker and UserImporter open their own connection with the same settings.
 */
final class CodeIgniterPdo
{
    /** @param array<string, mixed> $group e.g. ['DBDriver' => 'MySQLi', 'hostname' => ..., 'database' => ...] */
    public static function connect(array $group): \PDO
    {
        $g = array_change_key_case($group, CASE_LOWER);
        $driver = strtolower((string) ($g['dbdriver'] ?? ''));
        $host = (string) ($g['hostname'] ?? 'localhost');
        $port = isset($g['port']) && $g['port'] !== '' ? ';port='.$g['port'] : '';
        $database = (string) ($g['database'] ?? '');

        $dsn = match (true) {
            (bool) preg_match('/^(mysql|pgsql|sqlite):/', (string) ($g['dsn'] ?? '')) => $g['dsn'], // already a PDO DSN
            in_array($driver, ['mysqli', 'mysql', 'pdo_mysql'], true) => "mysql:host={$host}{$port};dbname={$database};charset=".($g['charset'] ?? 'utf8mb4'),
            in_array($driver, ['postgre', 'postgres', 'pgsql'], true) => "pgsql:host={$host}{$port};dbname={$database}",
            in_array($driver, ['sqlite3', 'sqlite'], true) => 'sqlite:'.$database,
            default => throw new \InvalidArgumentException("Unsupported CodeIgniter database driver: {$driver}"),
        };

        return new \PDO($dsn, $g['username'] ?? null, $g['password'] ?? null, [\PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION]);
    }
}
