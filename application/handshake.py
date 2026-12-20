import hashlib
import hmac
import json


class HandshakeManager:
    """
    Manages shared-key mutual authentication and control messages:
      - SENDER_HELLO:   Shared key token + file metadata + total_packets
      - RECEIVER_HELLO: Shared key token confirmation to start transfer
      - RECEIVER_OK:    Shared key token + verified hash to stop sender loop
    """

    @staticmethod
    def derive_key_token(shared_key: str) -> str:
        """Hashes the shared key so both sides verify a match without exposing plaintext."""
        normalized = shared_key.strip().encode("utf-8")
        return hashlib.sha256(normalized).hexdigest()[:32]

    @classmethod
    def build_sender_hello(cls, shared_key: str, file_info: dict) -> bytes:
        payload = {
            "msg_type": "SENDER_HELLO",
            "key_token": cls.derive_key_token(shared_key),
            "file_info": file_info,
        }
        return json.dumps(payload, separators=(",", ":")).encode("utf-8")

    @classmethod
    def build_receiver_hello(cls, shared_key: str) -> bytes:
        payload = {
            "msg_type": "RECEIVER_HELLO",
            "key_token": cls.derive_key_token(shared_key),
            "status": "READY",
        }
        return json.dumps(payload, separators=(",", ":")).encode("utf-8")

    @classmethod
    def build_receiver_ok(cls, shared_key: str, verified_sha256: str) -> bytes:
        payload = {
            "msg_type": "RECEIVER_OK",
            "key_token": cls.derive_key_token(shared_key),
            "status": "OK",
            "sha256": verified_sha256,
        }
        return json.dumps(payload, separators=(",", ":")).encode("utf-8")

    @classmethod
    def verify_control_message(
        cls, raw_bytes: bytes, shared_key: str, expected_msg_type: str
    ) -> dict | None:
        """
        Validates a scanned control QR payload.
        Returns the parsed dict if both msg_type and shared key match; otherwise None.
        """
        try:
            data = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None

        if data.get("msg_type") != expected_msg_type:
            return None

        expected_token = cls.derive_key_token(shared_key)
        received_token = str(data.get("key_token", ""))

        if not hmac.compare_digest(expected_token, received_token):
            return None

        return data