import hashlib
import io
import math
import tarfile
from pathlib import Path


class ApplicationPackager:
    """
    Compresses a file or folder at maximum LZMA2 compression (preset 9),
    computes SHA-256 integrity hash, and unpacks verified payloads.
    """

    @staticmethod
    def pack(target_path: str, max_chunk_bytes: int = 2000) -> tuple[bytes, dict]:
        """
        Sender side: Archives and maximally compresses a file or folder.
        Returns (compressed_bytes, file_info_dict) so file_info + total_packets
        can be embedded into the initial Shared Key Handshake QR.
        """
        path = Path(target_path).resolve()
        if not path.exists():
            raise FileNotFoundError(f"Path not found: {target_path}")

        buffer = io.BytesIO()
        # tar + xz (LZMA2 preset 9) gives maximum built-in compression
        with tarfile.open(fileobj=buffer, mode="w:xz", preset=9) as tar:
            tar.add(path, arcname=path.name)

        compressed_payload = buffer.getvalue()
        payload_size = len(compressed_payload)
        total_packets = max(1, math.ceil(payload_size / max_chunk_bytes))
        payload_hash = hashlib.sha256(compressed_payload).hexdigest()

        file_info = {
            "name": path.name,
            "type": "folder" if path.is_dir() else "file",
            "compressed_size": payload_size,
            "chunk_size": max_chunk_bytes,
            "total_packets": total_packets,
            "sha256": payload_hash,
        }

        return compressed_payload, file_info

    @staticmethod
    def unpack(compressed_payload: bytes, expected_sha256: str, output_dir: str = "./received") -> dict:
        """
        Receiver side: Verifies SHA-256 against the handshake metadata
        and extracts the file or folder to disk.
        """
        actual_hash = hashlib.sha256(compressed_payload).hexdigest()
        if actual_hash != expected_sha256:
            raise ValueError(
                f"SHA-256 mismatch! Expected {expected_sha256}, got {actual_hash}."
            )

        out_path = Path(output_dir).resolve()
        out_path.mkdir(parents=True, exist_ok=True)

        buffer = io.BytesIO(compressed_payload)
        with tarfile.open(fileobj=buffer, mode="r:xz") as tar:
            try:
                tar.extractall(path=out_path, filter="data")
            except TypeError:
                # Fallback for Python < 3.12
                tar.extractall(path=out_path)

        return {
            "status": "success",
            "output_dir": str(out_path),
            "verified_sha256": actual_hash,
        }