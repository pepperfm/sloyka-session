<?php

declare(strict_types=1);

namespace Sloyka\Session\Csrf;

use Sloyka\Http\Transport\RequestTransport;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Csrf\CsrfToken;
use Symfony\Component\Security\Csrf\CsrfTokenManager;

/*
 * Один явный X-CSRF-Token, token ID определяется серверным маршрутом.
 */
final readonly class CsrfTokens
{
    public function __construct(private RequestTransport $transport)
    {
    }

    public function issue(Request $request, string $action): string
    {
        return $this->manager($request)->getToken($action)->getValue();
    }

    /**
     * @param \Closure(Request): Response $next
     */
    public function protect(Request $request, \Closure $next, string $action): Response
    {
        $original = $this->transport->original($request);
        if (
            in_array($original->getMethod(), ['GET', 'HEAD'], true)
            && in_array($request->getMethod(), ['GET', 'HEAD'], true)
        ) {
            return $next($request);
        }
        if (!$this->isValid($request, $action)) {
            return new Response('Forbidden', 403, ['Cache-Control' => 'private, no-store']);
        }

        return $next($request);
    }

    public function isValid(Request $request, string $action): bool
    {
        $original = $this->transport->original($request);
        $values = $original->headers->all('X-CSRF-Token');
        $token = $values[0] ?? null;

        return count($values) === 1
            && is_string($token)
            && preg_match('/^[A-Za-z0-9_.-]{1,512}$/D', $token) === 1
            && $request->hasSession(true)
            && $request->getSession()->isStarted()
            && $this->manager($request)->isTokenValid(new CsrfToken($action, $token));
    }

    private function manager(Request $request): CsrfTokenManager
    {
        if (!$request->hasSession(true) || !$request->getSession()->isStarted()) {
            throw new \LogicException('An active request session is required.');
        }

        return new CsrfTokenManager(storage: new RequestTokenStorage($request->getSession()));
    }
}
