---
name: sloyka-session
description: Use Sloyka native sessions, CSRF, validation errors and flash. Use for stateful POST forms and session boundaries.
---

# Session / CSRF
SessionModule подключается явно с SessionConfig; private storage за пределами public. Сохрани SessionBoundary в bootstrap/request.php; при Vue + DB cleanup соединения происходит до session commit, при исключении abort. Не вызывай session_start() из контроллера.
Используй существующие CsrfTokens, FlashErrors и middleware приложения по актуальным сигнатурам. CSRF проверяется сервером. Не отключай CSRF ради тестов. Не считай GET допустимым методом изменения состояния.
FlashErrors::put($request, 'notes.index', $errors) привязывает ошибки к именованной GET-странице; clear очищает их после успешного ввода. Проверяй доставку только целевой странице. Если установлен актуальный frontend с PageNavigation/flash, используй его для сообщений после редиректа; не дублируй хранение вручную.
