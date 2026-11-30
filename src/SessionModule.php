<?php

declare(strict_types=1);

namespace Framework\Session;

use Framework\Core\Module;
use Framework\Core\Registration;

use function DI\autowire;
use function DI\value;

/** Регистрация не запускает сессию; boundary подключается явно в entrypoint. */
final readonly class SessionModule implements Module
{
    public function __construct(private SessionConfig $config)
    {
    }

    public function id(): string
    {
        return 'session';
    }

    /** @return list<string> */
    public function dependencies(): array
    {
        return ['http'];
    }

    public function register(Registration $registration): void
    {
        $registration->define(SessionConfig::class, value($this->config), overridable: false);
        $registration->define(SessionBoundary::class, autowire(), overridable: false);
        $registration->define(CsrfTokens::class, autowire(), overridable: false);
        $registration->define(FlashErrors::class, autowire(), overridable: false);
    }
}
