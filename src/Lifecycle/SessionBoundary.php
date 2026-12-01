<?php

declare(strict_types=1);

namespace Sloyka\Session\Lifecycle;

use Sloyka\Session\Flash\FlashErrors;
use Sloyka\Http\Flash\FlashData;
use Sloyka\Http\Flash\FlashScope;
use Sloyka\Http\Transport\RequestTransport;
use Symfony\Component\HttpFoundation\Cookie;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\NativeSessionStorage;
use Symfony\Component\HttpFoundation\Session\Storage\Proxy\AbstractProxy;

/*
 * Нативная files session на границе подготовленного ответа.
 */
final readonly class SessionBoundary
{
    private const string LAST = '_framework.last_activity';

    private const string REVOKED = '_framework.revoked';

    public function __construct(
        private SessionConfig $config,
        private RequestTransport $transport,
        private FlashErrors $errors,
        private FlashData $flash,
    ) {
    }

    /**
     * @param \Closure(Request): Response $next
     */
    public function handle(Request $request, \Closure $next): Response
    {
        if (
            self::status() !== PHP_SESSION_NONE
            || ini_get('session.save_handler') !== 'files'
            || $request->hasSession(true)
        ) {
            throw new \LogicException('Expected inactive native files session.');
        }
        $original = $this->transport->original($request);
        $path = $this->config->storagePath();
        $name = $this->config->cookieName;
        $options = [
            'name' => $name,
            'save_path' => $path,
            'use_cookies' => '0',
            'use_only_cookies' => '1',
            'use_trans_sid' => '0',
            'cache_limiter' => '',
            'use_strict_mode' => '1',
            'cache_expire' => '0',
            'gc_probability' => '1',
            'gc_divisor' => '100',
            'gc_maxlifetime' => (string) $this->config->idleSeconds,
            'cookie_lifetime' => '0',
            'lazy_write' => '1',
        ];
        $previous = [];
        $oldId = session_id();
        if ($oldId === false) {
            throw new \RuntimeException('Cannot read native session ID.');
        }
        $hadSession = array_key_exists('_SESSION', $GLOBALS);
        $oldSession = $_SESSION ?? null;
        $attached = false;
        try {
            $session = self::native(function () use ($options, &$previous, $original, $name): Session {
                foreach ($options as $key => $value) {
                    $previous[$key] = ini_get("session.$key");
                    if (ini_set("session.$key", $value) === false) {
                        throw new \RuntimeException('Session configuration failed.');
                    }
                }
                $storage = new NativeSessionStorage(['use_cookies' => '0'], new class extends AbstractProxy {
                });
                $candidate = $original->cookies->all()[$name] ?? '';
                $storage->setId(is_string($candidate) && preg_match('/^[a-zA-Z0-9,-]{22,250}$/D', $candidate) === 1 ? $candidate : '');
                $session = new Session($storage);
                /* Symfony checks the global cookie too; the explicit Request is authoritative. */
                $hadCookie = array_key_exists($name, $_COOKIE);
                $oldCookie = $_COOKIE[$name] ?? null;
                unset($_COOKIE[$name]);
                try {
                    $session->start();
                } finally {
                    if ($hadCookie) {
                        $_COOKIE[$name] = $oldCookie;
                    }
                }
                $now = time();
                $last = $session->get(self::LAST);
                if (
                    $session->has(self::REVOKED)
                    || (is_int($last) && $last <= $now - $this->config->idleSeconds)
                ) {
                    self::revokeAndRotate($session);
                }
                $session->set(self::LAST, $now);

                return $session;
            });
            $request->setSession($session);
            $attached = true;
            $response = $next($request);
            if ($response->getStatusCode() >= 500) {
                return $response;
            }
            if (!$session->isStarted() || self::status() !== PHP_SESSION_ACTIVE) {
                throw new \LogicException('Session was closed before commit.');
            }
            $this->errors->finish($request, $response);
            $this->flash->finish($request, $response);
            $response->headers->setCookie(Cookie::create(
                name: $name,
                value: $session->getId(),
                expire: $this->config->cookieLifetime === 0 ? 0 : time() + $this->config->cookieLifetime,
                path: $this->config->cookiePath,
                secure: $this->config->forceSecure || $original->isSecure(),
                httpOnly: true,
                sameSite: Cookie::SAMESITE_LAX,
            ));
            $response->headers->set('Cache-Control', 'private, no-store');
            self::native(static fn() => $session->save());
            if (self::status() !== PHP_SESSION_NONE) {
                throw new \RuntimeException('Session did not close.');
            }

            return $response;
        } finally {
            $this->errors->forget($request);
            $this->flash->forget($request);
            if ($attached) {
                /* HttpFoundation has no unsetSession(); detach the closed native object. */
                $request->setSessionFactory(static fn(): never => throw new \LogicException('Session boundary is closed.'));
            }
            try {
                self::native(static function () use ($oldId, $previous): void {
                    $failure = null;
                    try {
                        if (self::status() === PHP_SESSION_ACTIVE && !session_abort()) {
                            throw new \RuntimeException('Session abort failed.');
                        }
                    } catch (\Throwable $e) {
                        $failure = $e;
                    }
                    try {
                        if (session_id($oldId) === false) {
                            throw new \RuntimeException('Session ID restore failed.');
                        }
                    } catch (\Throwable $e) {
                        $failure ??= $e;
                    }
                    foreach (array_reverse($previous, true) as $key => $value) {
                        try {
                            if (ini_set("session.$key", (string) $value) === false) {
                                throw new \RuntimeException('Session option restore failed.');
                            }
                        } catch (\Throwable $e) {
                            $failure ??= $e;
                        }
                    }
                    if ($failure !== null) {
                        throw $failure;
                    }
                });
            } finally {
                if ($hadSession) {
                    $_SESSION = $oldSession;
                } else {
                    unset($_SESSION);
                }
            }
        }
    }

    /*
     * Отзывает предыдущую сессию при смене identity, включая старые CSRF и flash.
     */
    public function reset(Request $request): void
    {
        $this->transport->original($request);
        $session = $request->hasSession(true) ? $request->getSession() : null;
        if (
            !$session instanceof Session
            || !$session->isStarted()
            || self::status() !== PHP_SESSION_ACTIVE
        ) {
            throw new \LogicException('An active native session is required.');
        }

        self::native(static fn() => self::revokeAndRotate($session));
        $this->errors->forget($request);
        $this->flash->forget($request);
        FlashScope::clear($request);
    }

    /*
     * Сначала записывает пустую отозванную сессию под старой блокировкой.
     * Удаление файла через migrate(true) оставило бы ожидающим процессам старый inode с identity.
     * Старый ID никогда не связывается с новым; tombstone удаляется штатным session GC.
     */
    private static function revokeAndRotate(Session $session): void
    {
        $session->clear();
        $session->getFlashBag()->clear();
        $session->set(self::REVOKED, true);
        if (!$session->migrate(false)) {
            throw new \RuntimeException('Session reset failed.');
        }
        $session->remove(self::REVOKED);
        $session->getMetadataBag()->stampNew();
        $session->set(self::LAST, time());
    }

    /**
     * Native warnings must abort the request, not escape through SAPI.
     *
     * @template T
     *
     * @param \Closure(): T $operation
     *
     * @return T
     */
    private static function native(\Closure $operation): mixed
    {
        set_error_handler(static function (int $severity, string $message): never {
            throw new \ErrorException($message, 0, $severity);
        });
        try {
            return $operation();
        } finally {
            restore_error_handler();
        }
    }

    /**
     * @phpstan-impure
     */
    private static function status(): int
    {
        return session_status();
    }
}
