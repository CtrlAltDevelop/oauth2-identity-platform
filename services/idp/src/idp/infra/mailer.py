"""Outgoing mail. SMTP (Mailpit in dev) when IDP_SMTP_HOST is set, otherwise the log (dev only)."""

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
