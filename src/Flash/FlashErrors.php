<?php

declare(strict_types=1);

namespace Sloyka\Session\Flash;

use Sloyka\Http\Transport\RequestTransport;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\Session\Session;

/*
 * Один default error bag, привязанный к именованной GET-странице.
 */
final class FlashErrors
{
    private const string KEY = '_framework.errors';

    /**
     * @var \WeakMap<Request, array{
     *     response: Response,
     *     content: string,
     *     target: string,
     *     errors: array<string, string>
     * }>
     */
    private \WeakMap $delivered;

    public function __construct(private readonly RequestTransport $transport)
    {
        $this->delivered = new \WeakMap();
    }

    /**
     * @param array<string, string> $errors
     */
    public function put(Request $request, string $target, array $errors): void
    {
        if ($target === '' || $errors === []) {
            throw new \LogicException('Expected targeted field errors.');
        }
        foreach ($errors as $field => $message) {
            if (
                $field === ''
                || $message === ''
                || preg_match('//u', $field . $message) !== 1
            ) {
                throw new \LogicException('Invalid field error.');
            }
        }
        $this->session($request)->getFlashBag()->set(self::KEY, ['target' => $target, 'errors' => $errors]);
    }

    /**
     * @return array<string, string>
     */
    public function peek(Request $request, string $target): array
    {
        $bag = $this->session($request)->getFlashBag()->peek(self::KEY);
        if (($bag['target'] ?? null) !== $target || !is_array($bag['errors'] ?? null)) {
            return [];
        }
        $errors = [];
        foreach ($bag['errors'] as $field => $message) {
            if (!is_string($field) || !is_string($message)) {
                throw new \LogicException('Invalid stored field error.');
            }
            $errors[$field] = $message;
        }

        return $errors;
    }

    public function clear(Request $request, string $target): void
    {
        if ($this->peek($request, $target) !== []) {
            $this->session($request)->getFlashBag()->get(self::KEY);
        }
    }

    /**
     * @param array<string, string> $errors
     */
    public function delivered(Request $request, Response $response, string $target, array $errors): void
    {
        $content = $response->getContent();
        if (
            $errors !== []
            && $response->getStatusCode() === 200
            && is_string($content)
            && $content !== ''
        ) {
            $this->delivered[$request] = [
                'response' => $response,
                'content' => $content,
                'target' => $target,
                'errors' => $errors,
            ];
        }
    }

    /**
     * @internal вызывается после prepare и SAPI guard
     */
    public function finish(Request $request, Response $response): void
    {
        $delivery = $this->delivered[$request] ?? null;
        $original = $this->transport->original($request);
        $purpose = implode(',', [...$original->headers->all('Purpose'), ...$original->headers->all('Sec-Purpose')]);
        if (
            $delivery !== null
            && $delivery['response'] === $response
            && $response->getContent() === $delivery['content']
            && $response->getStatusCode() === 200
            && $original->isMethod('GET')
            && !str_contains(strtolower($purpose), 'prefetch')
            && $this->peek($request, $delivery['target']) === $delivery['errors']
        ) {
            $this->clear($request, $delivery['target']);
        }
    }

    /**
     * @internal
     */
    public function forget(Request $request): void
    {
        unset($this->delivered[$request]);
    }

    private function session(Request $request): Session
    {
        $session = $request->getSession();
        if (!$session instanceof Session || !$session->isStarted()) {
            throw new \LogicException('An active native session is required.');
        }

        return $session;
    }
}
