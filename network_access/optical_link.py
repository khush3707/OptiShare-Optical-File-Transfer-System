# Convert binary packet data into QR codes and transfer those QR codes visually between two devices.

import base64
import cv2
import numpy as np
import qrcode
import zxingcpp


class OpticalLink:
    """
    Network Access Layer:
    - Encodes raw InternetPacket bytes into Base85 QR frames (up to Version 40).
    - Preserves exact integer pixel module sizes (no distortion).
    - Captures and decodes peer QR frames from the webcam using zxing-cpp.
    """

    def __init__(self, camera_index: int = 0, target_display_size: int = 740):
        self.camera_index = camera_index
        self.target_display_size = target_display_size
        self._cap: cv2.VideoCapture | None = None

    # Encoding: converts an Internet packet into a QR image.    

    def encode_packet_to_qr(self, raw_packet: bytes) -> np.ndarray:
        """
        Converts raw bytes into a high-contrast BGR NumPy image.
        Computes an exact integer box_size so modules are never distorted.
        """
        ascii_payload = base64.b85encode(raw_packet).decode("ascii")

        qr = qrcode.QRCode(
            version=None,  # Auto-fit up to Version 40
            error_correction=qrcode.constants.ERROR_CORRECT_L,
            box_size=1,
            border=4,
        )
        qr.add_data(ascii_payload)  #Add data
        qr.make(fit=True)

        modules_with_border = qr.modules_count + 8  # 4-module quiet zone on each side
        scale = max(2, self.target_display_size // modules_with_border)

        pil_img = qr.make_image(fill_color="black", back_color="white").convert("RGB")
        rgb_img = np.array(pil_img)
        bgr_img = cv2.cvtColor(rgb_img, cv2.COLOR_RGB2BGR) # as opencv uses BGR channel ordering

        exact_size = modules_with_border * scale
        return cv2.resize(
            bgr_img,
            (exact_size, exact_size),
            interpolation=cv2.INTER_NEAREST,
        )

    #Decoding: performs the reverse operation

    def decode_qr_from_frame(self, frame: np.ndarray) -> bytes | None:
        """
        Decodes a Base85-encoded InternetPacket from a BGR frame using zxing-cpp.
        Returns raw packet bytes on success, or None if no valid QR is found.
        """
        results = zxingcpp.read_barcodes(frame)
        if not results:
            return None

        decoded_text = results[0].text
        if not decoded_text:
            return None

        try:
            return base64.b85decode(decoded_text.encode("ascii"))
        except ValueError:
            return None

    # Camera & Display Management 

    def open_camera(self) -> None:
        if self._cap is None or not self._cap.isOpened():
            self._cap = cv2.VideoCapture(self.camera_index)
            if not self._cap.isOpened():
                raise RuntimeError(f"Could not open webcam at index {self.camera_index}.")

    def read_camera_packet(self, show_preview: bool = False, preview_title: str = "Camera") -> bytes | None:
        """Grabs a single frame from the webcam and tries to decode a packet."""
        if self._cap is None:
            self.open_camera()

        ret, frame = self._cap.read()
        if not ret or frame is None:
            return None

        if show_preview:
            cv2.imshow(preview_title, frame)

        return self.decode_qr_from_frame(frame)

    def show_qr(self, qr_image: np.ndarray, window_title: str = "QR Transfer", status_text: str = "") -> None:
        """Displays a QR image with an optional status bar at the bottom."""
        canvas = qr_image.copy()
        if status_text:
            bar_height = 40
            bar = np.zeros((bar_height, canvas.shape[1], 3), dtype=np.uint8)
            cv2.putText(
                bar,
                status_text,
                (12, 27),
                cv2.FONT_HERSHEY_SIMPLEX,
                0.7,
                (0, 255, 0),
                2,
                cv2.LINE_AA,
            )
            canvas = np.vstack([canvas, bar])

        cv2.imshow(window_title, canvas)

    def close(self) -> None:
        if self._cap is not None:
            self._cap.release()
            self._cap = None
        cv2.destroyAllWindows()