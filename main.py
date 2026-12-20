import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog
import cv2

from application.handshake import HandshakeManager
from application.packager import ApplicationPackager
from internet.packet import InternetPacket, PacketType, derive_session_id
from network_access.optical_link import OpticalLink
from transport.segmenter import TransportReceiver, TransportSender


def run_sender(
    shared_key: str,
    target_path: str,
    chunk_size: int = 1800,
    frame_interval: float = 0.25,
    camera_index: int = 0,
) -> None:
    print("\n[Application Layer] Archiving and compressing target (LZMA2 preset 9)...")
    compressed_payload, file_info = ApplicationPackager.pack(
        target_path, max_chunk_bytes=chunk_size
    )
    print(
        f"[Application Layer] Ready: '{file_info['name']}' ({file_info['type']}) | "
        f"Compressed: {file_info['compressed_size']} bytes | "
        f"Total Packets: {file_info['total_packets']}"
    )

    # Layer 3: Transport
    transport_tx = TransportSender(compressed_payload, max_chunk_bytes=chunk_size)

    # Layer 2: Internet
    session_id = derive_session_id(shared_key)

    # Layer 1: Network Access
    link = OpticalLink(camera_index=camera_index, target_display_size=740)
    link.open_camera()

    try:
        # ---------- PHASE 1: Mutual Shared-Key Handshake ----------
        hello_app_bytes = HandshakeManager.build_sender_hello(shared_key, file_info)
        hello_net_pkt = InternetPacket(
            packet_type=PacketType.HANDSHAKE_SENDER,
            session_id=session_id,
            payload=hello_app_bytes,
        ).to_bytes()
        hello_qr = link.encode_packet_to_qr(hello_net_pkt)

        print("[Handshake] Displaying SENDER_HELLO QR & scanning for RECEIVER_HELLO (press 'q' to quit)...")
        while True:
            link.show_qr(
                hello_qr,
                window_title="SENDER - QR Output",
                status_text=f"HANDSHAKE | Packets: {file_info['total_packets']} | Waiting for Receiver...",
            )
            raw_scanned = link.read_camera_packet(
                show_preview=True, preview_title="SENDER - Webcam"
            )

            if raw_scanned is not None:
                net_pkt = InternetPacket.from_bytes(
                    raw_scanned, expected_session_id=session_id
                )
                if net_pkt and net_pkt.packet_type == PacketType.HANDSHAKE_RECEIVER:
                    verified = HandshakeManager.verify_control_message(
                        net_pkt.payload, shared_key, "RECEIVER_HELLO"
                    )
                    if verified is not None:
                        print("[Handshake] Shared key verified! Starting packet transmission...")
                        break

            if (cv2.waitKey(1) & 0xFF) == ord("q"):
                print("[Aborted] Cancelled during handshake.")
                return

        # ---------- PHASE 2: Cyclic Data Transmission + ACK_OK Scanning ----------
        cycle_num = 1
        pkt_in_cycle = 0
        total = transport_tx.total_packets

        for raw_segment in transport_tx.cycle_segments():
            net_data_pkt = InternetPacket(
                packet_type=PacketType.DATA,
                session_id=session_id,
                payload=raw_segment,
            ).to_bytes()
            data_qr = link.encode_packet_to_qr(net_data_pkt)

            pkt_in_cycle += 1
            if pkt_in_cycle > total:
                pkt_in_cycle = 1
                cycle_num += 1

            status = f"TX Cycle #{cycle_num} | Packet {pkt_in_cycle}/{total} | Scanning for OK..."
            link.show_qr(data_qr, window_title="SENDER - QR Output", status_text=status)

            # Hold current QR frame on screen for frame_interval while scanning webcam continuously
            deadline = time.monotonic() + frame_interval
            while time.monotonic() < deadline:
                raw_scanned = link.read_camera_packet(
                    show_preview=True, preview_title="SENDER - Webcam"
                )
                if raw_scanned is not None:
                    net_pkt = InternetPacket.from_bytes(
                        raw_scanned, expected_session_id=session_id
                    )
                    if net_pkt and net_pkt.packet_type == PacketType.ACK_OK:
                        ok_msg = HandshakeManager.verify_control_message(
                            net_pkt.payload, shared_key, "RECEIVER_OK"
                        )
                        if ok_msg and ok_msg.get("sha256") == file_info["sha256"]:
                            print(
                                f"\n[Success] RECEIVER_OK confirmed after {cycle_num} cycle(s)!"
                            )
                            print(f"[Verified SHA-256] {file_info['sha256']}")
                            return

                if (cv2.waitKey(1) & 0xFF) == ord("q"):
                    print("\n[Aborted] Transfer stopped by user.")
                    return

    finally:
        link.close()


def run_receiver(
    shared_key: str,
    output_dir: str = "./received",
    camera_index: int = 0,
) -> None:
    session_id = derive_session_id(shared_key)
    link = OpticalLink(camera_index=camera_index, target_display_size=740)
    link.open_camera()

    try:
        # ---------- PHASE 1: Mutual Shared-Key Handshake ----------
        rx_hello_app = HandshakeManager.build_receiver_hello(shared_key)
        rx_hello_net = InternetPacket(
            packet_type=PacketType.HANDSHAKE_RECEIVER,
            session_id=session_id,
            payload=rx_hello_app,
        ).to_bytes()
        rx_hello_qr = link.encode_packet_to_qr(rx_hello_net)

        print("[Handshake] Displaying RECEIVER_HELLO QR & scanning for SENDER_HELLO (press 'q' to quit)...")
        file_info: dict | None = None
        first_data_segment: bytes | None = None

        while True:
            status_text = (
                "HANDSHAKE | Scanning for Sender..."
                if file_info is None
                else f"KEY MATCHED | Receiving '{file_info['name']}' ({file_info['total_packets']} pkts)..."
            )
            # Keep showing RECEIVER_HELLO until the first DATA packet arrives
            link.show_qr(
                rx_hello_qr,
                window_title="RECEIVER - QR Output",
                status_text=status_text,
            )

            raw_scanned = link.read_camera_packet(
                show_preview=True, preview_title="RECEIVER - Webcam"
            )
            if raw_scanned is not None:
                net_pkt = InternetPacket.from_bytes(
                    raw_scanned, expected_session_id=session_id
                )
                if net_pkt:
                    if (
                        net_pkt.packet_type == PacketType.HANDSHAKE_SENDER
                        and file_info is None
                    ):
                        hello_data = HandshakeManager.verify_control_message(
                            net_pkt.payload, shared_key, "SENDER_HELLO"
                        )
                        if hello_data and "file_info" in hello_data:
                            file_info = hello_data["file_info"]
                            print(
                                f"[Handshake] Verified Sender! Incoming '{file_info['name']}' "
                                f"({file_info['type']}) | Total Packets: {file_info['total_packets']}"
                            )

                    elif (
                        net_pkt.packet_type == PacketType.DATA
                        and file_info is not None
                    ):
                        first_data_segment = net_pkt.payload
                        break

            if (cv2.waitKey(1) & 0xFF) == ord("q"):
                print("[Aborted] Cancelled during handshake.")
                return

        # ---------- PHASE 2: Packet Collection & Cyclic Deduplication ----------
        total_packets = int(file_info["total_packets"])
        transport_rx = TransportReceiver(expected_total_packets=total_packets)

        if first_data_segment is not None:
            transport_rx.receive_segment(first_data_segment)

        while not transport_rx.is_complete:
            progress = transport_rx.progress_percent()
            missing_count = len(transport_rx.missing_packets)
            status = (
                f"RX: {transport_rx.received_count}/{total_packets} "
                f"({progress:.1f}%) | Missing: {missing_count}"
            )
            link.show_qr(
                rx_hello_qr, window_title="RECEIVER - QR Output", status_text=status
            )

            raw_scanned = link.read_camera_packet(
                show_preview=True, preview_title="RECEIVER - Webcam"
            )
            if raw_scanned is not None:
                net_pkt = InternetPacket.from_bytes(
                    raw_scanned, expected_session_id=session_id
                )
                if net_pkt and net_pkt.packet_type == PacketType.DATA:
                    res = transport_rx.receive_segment(net_pkt.payload)
                    if res == "ACCEPTED":
                        print(
                            f"[Transport] Received {transport_rx.received_count}/{total_packets} "
                            f"({transport_rx.progress_percent():.1f}%)"
                        )

            if (cv2.waitKey(1) & 0xFF) == ord("q"):
                print("\n[Aborted] Transfer interrupted by user.")
                return

        # ---------- PHASE 3: Reassembly, SHA-256 Verification & RECEIVER_OK ----------
        print("\n[Transport] All packets collected! Reassembling stream...")
        reassembled_payload = transport_rx.reassemble()

        print("[Application Layer] Verifying SHA-256 and extracting archive...")
        unpack_result = ApplicationPackager.unpack(
            compressed_payload=reassembled_payload,
            expected_sha256=file_info["sha256"],
            output_dir=output_dir,
        )
        print(f"[Success] Extracted to: {unpack_result['output_dir']}")
        print(f"[Verified SHA-256] {unpack_result['verified_sha256']}")

        # Display RECEIVER_OK QR so the Sender knows it can stop sending
        ok_app = HandshakeManager.build_receiver_ok(
            shared_key, unpack_result["verified_sha256"]
        )
        ok_net = InternetPacket(
            packet_type=PacketType.ACK_OK,
            session_id=session_id,
            payload=ok_app,
        ).to_bytes()
        ok_qr = link.encode_packet_to_qr(ok_net)

        print("[ACK] Displaying RECEIVER_OK QR for Sender (press 'q' once Sender stops)...")
        while True:
            link.show_qr(
                ok_qr,
                window_title="RECEIVER - QR Output",
                status_text="TRANSFER COMPLETE (OK) | Press 'q' once Sender stops",
            )
            if (cv2.waitKey(30) & 0xFF) == ord("q"):
                break

    finally:
        link.close()


def select_target_path() -> str:
    """Opens a small selector window to pick either a File or a Folder via OS Explorer."""
    selected_path = ""

    root = tk.Tk()
    root.title("QR Transfer - Select Target")
    root.resizable(False, False)
    root.attributes("-topmost", True)

    width, height = 320, 130
    x = (root.winfo_screenwidth() - width) // 2
    y = (root.winfo_screenheight() - height) // 2
    root.geometry(f"{width}x{height}+{x}+{y}")

    def pick_file() -> None:
        nonlocal selected_path
        path = filedialog.askopenfilename(parent=root, title="Select File to Send")
        if path:
            selected_path = path
            root.destroy()

    def pick_folder() -> None:
        nonlocal selected_path
        path = filedialog.askdirectory(parent=root, title="Select Folder to Send")
        if path:
            selected_path = path
            root.destroy()

    tk.Label(
        root,
        text="Choose what you want to transfer:",
        font=("Segoe UI", 10),
        pady=12,
    ).pack()

    btn_frame = tk.Frame(root)
    btn_frame.pack(pady=5)

    tk.Button(btn_frame, text="Select File", width=14, command=pick_file).pack(
        side=tk.LEFT, padx=8
    )
    tk.Button(btn_frame, text="Select Folder", width=14, command=pick_folder).pack(
        side=tk.LEFT, padx=8
    )

    root.mainloop()
    return selected_path


def select_output_folder() -> str:
    """Opens native OS Explorer to pick the destination folder (falls back to ./received)."""
    root = tk.Tk()
    root.withdraw()
    root.attributes("-topmost", True)
    root.update()
    folder = filedialog.askdirectory(parent=root, title="Select Destination Folder")
    root.destroy()
    return folder


def main() -> None:
    print("=== Air-Gapped Optical QR File/Folder Transfer (4-Layer TCP/IP Model) ===")
    mode = input("Select mode — (1) Sender or (2) Receiver: ").strip()
    shared_key = input("Enter common shared key: ").strip()

    if not shared_key:
        print("Error: Shared key cannot be empty.")
        return

    if mode == "1":
        print("Opening file/folder selection window...")
        target = select_target_path()
        if not target or not Path(target).exists():
            print("No file or folder selected. Exiting.")
            return
        print(f"Selected: {target}")
        run_sender(shared_key=shared_key, target_path=target)

    elif mode == "2":
        print("Select destination folder in the dialog (or cancel to use ./received)...")
        out_dir = select_output_folder() or "./received"
        print(f"Saving to: {out_dir}")
        run_receiver(shared_key=shared_key, output_dir=out_dir)

    else:
        print("Invalid selection. Enter 1 for Sender or 2 for Receiver.")


if __name__ == "__main__":
    main()