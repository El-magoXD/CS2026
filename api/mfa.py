from __future__ import annotations

import base64
import os
import secrets

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

from api.database import DEFAULT_DATABASE_URL, PROJECT_ROOT


_LOCAL_KEY_PATH = PROJECT_ROOT / "data" / "totp_encryption.key"


def load_totp_encryption_key(
    database_url: str | None,
    explicit_key: bytes | None = None,
) -> bytes:
    if explicit_key is not None:
        if len(explicit_key) != 32:
            raise ValueError("The TOTP encryption key must contain exactly 32 bytes.")
        return explicit_key

    encoded_key = os.environ.get("CS2026_TOTP_ENCRYPTION_KEY")
    if encoded_key:
        try:
            key = base64.urlsafe_b64decode(encoded_key.encode("ascii"))
        except (ValueError, UnicodeEncodeError) as exc:
            raise ValueError("CS2026_TOTP_ENCRYPTION_KEY must be URL-safe base64.") from exc
        if len(key) != 32:
            raise ValueError("CS2026_TOTP_ENCRYPTION_KEY must decode to exactly 32 bytes.")
        return key

    url = database_url or os.environ.get("CS2026_DATABASE_URL", DEFAULT_DATABASE_URL)
    if url.startswith("sqlite"):
        if url.endswith(":memory:"):
            return get_random_bytes(32)
        _LOCAL_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
        try:
            with _LOCAL_KEY_PATH.open("xb") as key_file:
                key = get_random_bytes(32)
                key_file.write(key)
        except FileExistsError:
            key = _LOCAL_KEY_PATH.read_bytes()
        if len(key) != 32:
            raise RuntimeError(
                f"The TOTP encryption key at {_LOCAL_KEY_PATH} is invalid; "
                "restore a valid 32-byte key before starting the API."
            )
        if os.name == "posix":
            _LOCAL_KEY_PATH.chmod(0o600)
        return key

    raise RuntimeError(
        "Set CS2026_TOTP_ENCRYPTION_KEY on the server before using a remote database."
    )


def encrypt_totp_secret(secret: str, encryption_key: bytes) -> bytes:
    nonce = get_random_bytes(12)
    cipher = AES.new(encryption_key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(secret.encode("ascii"))
    return nonce + tag + ciphertext


def decrypt_totp_secret(payload: bytes, encryption_key: bytes) -> str:
    if len(payload) < 28:
        raise ValueError("Encrypted TOTP secret is incomplete.")
    nonce = payload[:12]
    tag = payload[12:28]
    ciphertext = payload[28:]
    cipher = AES.new(encryption_key, AES.MODE_GCM, nonce=nonce)
    secret = cipher.decrypt_and_verify(ciphertext, tag)
    return secret.decode("ascii")


def create_recovery_codes(count: int = 10) -> list[str]:
    return [secrets.token_hex(16).upper() for _ in range(count)]
