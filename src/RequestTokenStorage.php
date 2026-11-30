<?php

declare(strict_types=1);

namespace Framework\Session;

use SensitiveParameter;
use Symfony\Component\HttpFoundation\Session\SessionInterface;
use Symfony\Component\Security\Csrf\Exception\TokenNotFoundException;
use Symfony\Component\Security\Csrf\TokenStorage\TokenStorageInterface;

/** Хранение привязано к явно переданной сессии, не к RequestStack. */
final readonly class RequestTokenStorage implements TokenStorageInterface
{
    public function __construct(private SessionInterface $session)
    {
    }

    public function getToken(string $tokenId): string
    {
        $value = $this->session->get('_csrf/' . $tokenId);
        if (!is_string($value)) {
            throw new TokenNotFoundException();
        }

        return $value;
    }

    public function setToken(string $tokenId, #[SensitiveParameter] string $token): void
    {
        $this->session->set('_csrf/' . $tokenId, $token);
    }

    public function removeToken(string $tokenId): ?string
    {
        $value = $this->session->remove('_csrf/' . $tokenId);
        return is_string($value) ? $value : null;
    }

    public function hasToken(string $tokenId): bool
    {
        return is_string($this->session->get('_csrf/' . $tokenId));
    }
}
