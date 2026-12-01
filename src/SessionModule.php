<?php

declare(strict_types=1);

namespace Sloyka\Session;

use Sloyka\Session\Csrf\CsrfTokens;
use Sloyka\Session\Flash\FlashErrors;
use Sloyka\Session\Lifecycle\SessionBoundary;
use Sloyka\Session\Lifecycle\SessionConfig;
use Sloyka\Core\Composition\ModuleContract;
use Sloyka\Core\Composition\Registration;

use function DI\autowire;
use function DI\value;

/*
 * Регистрация не запускает сессию; boundary подключается явно в entrypoint.
 */
final readonly class SessionModule implements ModuleContract
{
    public function __construct(private SessionConfig $config)
    {
    }

    public function id(): string
    {
        return 'session';
    }

    /**
     * @return list<string>
     */
    public function dependencies(): array
    {
        return ['http'];
    }

    public function register(Registration $registration): void
    {
        $registration->define(SessionConfig::class, value($this->config), false);
        $registration->define(SessionBoundary::class, autowire(), false);
        $registration->define(CsrfTokens::class, autowire(), false);
        $registration->define(FlashErrors::class, autowire(), false);
    }
}
