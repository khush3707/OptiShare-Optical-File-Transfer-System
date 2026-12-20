import struct
import zlib
from dataclasses import dataclass
from typing import Iterator


HEADER_FORMAT = "!IIHI"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)  # 14 bytes


@dataclass(frozen=True)
class TransportSegment:
    seq_num: int
    total_packets: int
    payload: bytes

    def to_bytes(self) -> bytes:
        """Serializes the segment with a 14-byte header and CRC32 checksum."""
        payload_len = len(self.payload)
        crc = zlib.crc32(self.payload) & 0xFFFFFFFF
        header = struct.pack(
            HEADER_FORMAT,
            self.seq_num,
            self.total_packets,
            payload_len,
            crc,
        )
        return header + self.payload

    @classmethod
    def from_bytes(cls, raw_segment: bytes) -> "TransportSegment | None":
        """
        Deserializes and validates a segment.
        Returns None if the segment is truncated or fails CRC32 verification.
        """
        if len(raw_segment) < HEADER_SIZE:
            return None

        seq_num, total_packets, payload_len, expected_crc = struct.unpack(
            HEADER_FORMAT, raw_segment[:HEADER_SIZE]
        )
        payload = raw_segment[HEADER_SIZE:]

        if len(payload) != payload_len:
            return None

        actual_crc = zlib.crc32(payload) & 0xFFFFFFFF
        if actual_crc != expected_crc:
            return None

        if total_packets == 0 or seq_num >= total_packets:
            return None

        return cls(seq_num=seq_num, total_packets=total_packets, payload=payload)


class TransportSender:
    """
    Slices compressed application data into TransportSegments
    and yields them continuously in cycles until stopped.
    """

    def __init__(self, payload: bytes, max_chunk_bytes: int = 2000):
        if max_chunk_bytes <= 0:
            raise ValueError("max_chunk_bytes must be positive.")

        self.max_chunk_bytes = max_chunk_bytes
        self.segments: list[TransportSegment] = self._build_segments(payload)

    def _build_segments(self, payload: bytes) -> list[TransportSegment]:
        if not payload:
            return [TransportSegment(seq_num=0, total_packets=1, payload=b"")]

        chunks = [
            payload[i : i + self.max_chunk_bytes]
            for i in range(0, len(payload), self.max_chunk_bytes)
        ]
        total = len(chunks)
        return [
            TransportSegment(seq_num=idx, total_packets=total, payload=chunk)
            for idx, chunk in enumerate(chunks)
        ]

    @property
    def total_packets(self) -> int:
        return len(self.segments)

    def cycle_segments(self) -> Iterator[bytes]:
        """Infinitely cycles through serialized segments (0 -> N-1 -> 0 -> ...)."""
        while True:
            for segment in self.segments:
                yield segment.to_bytes()


class TransportReceiver:
    """
    Collects incoming segments, ignores duplicates and corrupted frames,
    and reassembles the original payload once all packets are received.
    """

    def __init__(self, expected_total_packets: int):
        if expected_total_packets <= 0:
            raise ValueError("expected_total_packets must be positive.")

        self.expected_total_packets = expected_total_packets
        self._buffer: dict[int, bytes] = {}

    def receive_segment(self, raw_segment: bytes) -> str:
        """
        Processes a raw segment from the Internet layer.
        Returns a status string: 'ACCEPTED', 'DUPLICATE', or 'CORRUPTED'.
        """
        segment = TransportSegment.from_bytes(raw_segment)
        if segment is None:
            return "CORRUPTED"

        if segment.total_packets != self.expected_total_packets:
            return "CORRUPTED"

        if segment.seq_num in self._buffer:
            return "DUPLICATE"

        self._buffer[segment.seq_num] = segment.payload
        return "ACCEPTED"

    @property
    def received_count(self) -> int:
        return len(self._buffer)

    @property
    def missing_packets(self) -> list[int]:
        return [i for i in range(self.expected_total_packets) if i not in self._buffer]

    @property
    def is_complete(self) -> bool:
        return len(self._buffer) == self.expected_total_packets

    def progress_percent(self) -> float:
        return (len(self._buffer) / self.expected_total_packets) * 100.0

    def reassemble(self) -> bytes:
        """Rebuilds the full compressed payload in sequence order."""
        if not self.is_complete:
            raise RuntimeError(
                f"Cannot reassemble: missing {len(self.missing_packets)} packet(s)."
            )
        return b"".join(self._buffer[i] for i in range(self.expected_total_packets))
        