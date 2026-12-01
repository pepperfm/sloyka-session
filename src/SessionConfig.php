<?php

declare(strict_types=1);

namespace Sloyka\Session;

/*
 * Явная политика native files: cookie и серверный idle timeout независимы.
 */
final readonly class SessionConfig
{
    public function __construct(
        public string $storageDir,
        public string $publicDir,
        public string $cookieName = 'TASKSID',
        public string $cookiePath = '/',
        public int $cookieLifetime = 0,
        public int $idleSeconds = 1800,
        public bool $forceSecure = false,
    ) {
        if (
            preg_match('/^[A-Za-z][A-Za-z0-9]*$/D', $cookieName) !== 1
            || preg_match('~^/[A-Za-z0-9_./-]*$~D', $cookiePath) !== 1
            || str_contains($cookiePath, '//')
            || $cookieLifetime < 0
            || $idleSeconds < 1
        ) {
            throw new \InvalidArgumentException('Invalid session configuration.');
        }
    }

    /* Проверяется при начале запроса, не при сборке метаданных. */
    public function storagePath(): string
    {
        $path = realpath($this->storageDir);
        $public = realpath($this->publicDir);
        if (
            $path === false
            || $public === false
            || !is_dir($path)
            || !is_dir($public)
            || $path === $public
            || str_starts_with($path, $public . DIRECTORY_SEPARATOR)
            || !is_readable($path)
            || !is_writable($path)
            || str_contains($path, ';')
        ) {
            throw new \LogicException('Invalid private session storage.');
        }

        return $path;
    }
}
