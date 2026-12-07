from __future__ import annotations

import hmac
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass

# Excludes visually ambiguous characters (0, O, 1, I, L)
DEFAULT_CAPTCHA_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
DEFAULT_CAPTCHA_LENGTH = 5
DEFAULT_CAPTCHA_TTL_SECONDS = 120.0


@dataclass(frozen=True)
class CaptchaChallenge:
    code: str
    created_at: float
    ttl_seconds: float = DEFAULT_CAPTCHA_TTL_SECONDS

    def is_expired(self, now: float) -> bool:
        return (now - self.created_at) > self.ttl_seconds


@dataclass(frozen=True)
class CaptchaVerification:
    valid: bool
    error_message: str | None = None
    requires_refresh: bool = False


class CaptchaService:
    """Generates and validates single-use, time-limited text CAPTCHA challenges."""

    def __init__(
        self,
        *,
        length: int = DEFAULT_CAPTCHA_LENGTH,
        alphabet: str = DEFAULT_CAPTCHA_ALPHABET,
        ttl_seconds: float = DEFAULT_CAPTCHA_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if length < 1:
            raise ValueError("CAPTCHA length must be at least 1.")
        if not alphabet:
            raise ValueError("CAPTCHA alphabet cannot be empty.")
        if ttl_seconds <= 0:
            raise ValueError("CAPTCHA TTL must be positive.")

        self.length = length
        self.alphabet = alphabet
        self.ttl_seconds = ttl_seconds
        self._clock = clock
        self._challenge: CaptchaChallenge | None = None
        self._consumed = False

    @property
    def current_challenge(self) -> CaptchaChallenge:
        if self._challenge is None:
            return self.new_challenge()
        return self._challenge

    def new_challenge(self) -> CaptchaChallenge:
        code = "".join(secrets.choice(self.alphabet) for _ in range(self.length))
        self._challenge = CaptchaChallenge(
            code=code,
            created_at=self._clock(),
            ttl_seconds=self.ttl_seconds,
        )
        self._consumed = False
        return self._challenge

    def verify(self, user_input: str) -> CaptchaVerification:
        if self._challenge is None or self._consumed:
            return CaptchaVerification(
                valid=False,
                error_message="El código CAPTCHA ya se ha utilizado. Se ha generado uno nuevo.",
                requires_refresh=True,
            )

        if self._challenge.is_expired(self._clock()):
            self._consumed = True
            return CaptchaVerification(
                valid=False,
                error_message="El código CAPTCHA ha caducado. Se ha generado uno nuevo.",
                requires_refresh=True,
            )

        normalized = user_input.strip().upper()
        if not normalized:
            return CaptchaVerification(
                valid=False,
                error_message="Introduce el código CAPTCHA.",
                requires_refresh=False,
            )

        self._consumed = True
        if hmac.compare_digest(normalized, self._challenge.code.upper()):
            return CaptchaVerification(valid=True)

        return CaptchaVerification(
            valid=False,
            error_message="El código CAPTCHA no es correcto. Inténtalo con el nuevo código.",
            requires_refresh=True,
        )
