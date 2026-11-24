"""Outgoing mail. SMTP (Mailpit in dev) when IDP_SMTP_HOST is set, otherwise the log (dev only)."""

import asyncio
from email.message import EmailMessage
from typing import Protocol

import aiosmtplib
import structlog

log = structlog.get_logger()
SMTP_TIMEOUT = 10


class Mailer(Protocol):
    async def send(self, to: str, subject: str, body: str) -> None: ...


class LogMailer:
    """Lite mode without SMTP: the message goes to the log so a developer can click the link.
    Never use outside local development: links in logs are credentials."""

    async def send(self, to: str, subject: str, body: str) -> None:
        log.warning("mail.logged", to=to, subject=subject, body=body)


class SmtpMailer:
    def __init__(self, host: str, port: int, sender: str) -> None:
        self._host, self._port, self._sender = host, port, sender

    async def send(self, to: str, subject: str, body: str) -> None:
        message = EmailMessage()
        message["From"], message["To"], message["Subject"] = self._sender, to, subject
        message.set_content(body)
        try:
            await aiosmtplib.send(
                message, hostname=self._host, port=self._port, timeout=SMTP_TIMEOUT
            )
        except (aiosmtplib.SMTPException, OSError):
            log.exception("mail.failed", subject=subject)  # never reveal delivery state to callers


class DeferredMailer:
    """Sends in the background so the HTTP answer takes the same time whether or not a message
    was sent: otherwise response time tells an attacker which addresses have accounts."""

    def __init__(self, inner: Mailer) -> None:
        self._inner = inner
        self._tasks: set[asyncio.Task[None]] = set()

    async def send(self, to: str, subject: str, body: str) -> None:
        task = asyncio.create_task(self._inner.send(to, subject, body))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def drain(self) -> None:
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
