from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from api.client import RemoteSession, encrypt_file_to_remote
from crypto.aes import encrypt_bytes, generate_aes_key
from crypto.rsa import encrypt_with_public, generate_rsa_keys
from services.file_service import decrypt_external_file


class ProgressCallbackTests(unittest.TestCase):
    def test_remote_encryption_reports_completed_crypto_stages(self) -> None:
        private_key, _ = generate_rsa_keys()
        session = RemoteSession(1, "alice", private_key, "test-token")
        stages: list[tuple[str, int, int]] = []

        with tempfile.TemporaryDirectory() as temporary_directory:
            source = Path(temporary_directory) / "original.bin"
            source.write_bytes(b"test content")
            response = Mock()
            response.json.return_value = {"id": 42}

            with patch("api.client._request", return_value=response):
                file_id = encrypt_file_to_remote(
                    source,
                    session,
                    lambda message, completed, total: stages.append(
                        (message, completed, total)
                    ),
                )

        self.assertEqual(file_id, 42)
        self.assertEqual([completed for _, completed, _ in stages], [0, 1, 2, 3, 4, 5])
        self.assertEqual(stages[-1][0], "Cifrado y almacenamiento completados")

    def test_external_decryption_reports_rsa_and_aes_stages(self) -> None:
        private_key, public_key = generate_rsa_keys()
        aes_key = generate_aes_key()
        plaintext = b"secret test content"
        nonce, tag, ciphertext = encrypt_bytes(plaintext, aes_key)
        wrapped_key = encrypt_with_public(aes_key, public_key)
        stages: list[tuple[str, int, int]] = []

        with tempfile.TemporaryDirectory() as temporary_directory:
            encrypted_path = Path(temporary_directory) / "file.enc"
            key_path = Path(temporary_directory) / "file.key.enc"
            output_path = Path(temporary_directory) / "output.bin"
            encrypted_path.write_bytes(nonce + tag + ciphertext)
            key_path.write_bytes(wrapped_key)

            result = decrypt_external_file(
                encrypted_path,
                key_path,
                private_key,
                output_path,
                lambda message, completed, total: stages.append(
                    (message, completed, total)
                ),
            )

            self.assertEqual(result, output_path)
            self.assertEqual(output_path.read_bytes(), plaintext)

        self.assertEqual([completed for _, completed, _ in stages], [0, 1, 2, 3, 4])
        self.assertIn("RSA-OAEP", stages[1][0])
        self.assertIn("AES-128-GCM", stages[2][0])
        self.assertEqual(stages[-1][0], "Descifrado completado")


if __name__ == "__main__":
    unittest.main()
