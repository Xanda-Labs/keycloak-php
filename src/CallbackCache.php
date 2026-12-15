<?php

namespace Deron\Keycloak;

use Psr\SimpleCache\CacheInterface;

/**
 * A PSR-16 cache over two callbacks, for frameworks whose cache isn't PSR-16
 * (CodeIgniter): new CallbackCache(fn ($k) => cache($k), fn ($k, $v, $ttl) => cache()->save($k, $v, $ttl)).
 * TokenVerifier only needs get() and set().
 */
final class CallbackCache implements CacheInterface
{
    /** @var callable(string): mixed */
    private $get;

    /** @var callable(string, mixed, int): mixed */
    private $set;

    public function __construct(callable $get, callable $set)
    {
        $this->get = $get;
        $this->set = $set;
    }

    public function get(string $key, mixed $default = null): mixed
    {
        return ($this->get)($key) ?? $default;
    }

    public function set(string $key, mixed $value, null|int|\DateInterval $ttl = null): bool
    {
        $seconds = $ttl instanceof \DateInterval ? (new \DateTimeImmutable('@0'))->add($ttl)->getTimestamp() : ($ttl ?? 3600);

        return (bool) ($this->set)($key, $value, $seconds);
    }

    public function delete(string $key): bool
    {
        return (bool) ($this->set)($key, null, 1);
    }

    public function clear(): bool
    {
        return false;
    }

    public function getMultiple(iterable $keys, mixed $default = null): iterable
    {
        foreach ($keys as $key) {
            yield $key => $this->get($key, $default);
        }
    }

    public function setMultiple(iterable $values, null|int|\DateInterval $ttl = null): bool
    {
        foreach ($values as $key => $value) {
            $this->set($key, $value, $ttl);
        }

        return true;
    }

    public function deleteMultiple(iterable $keys): bool
    {
        foreach ($keys as $key) {
            $this->delete($key);
        }

        return true;
    }

    public function has(string $key): bool
    {
        return $this->get($key) !== null;
    }
}
