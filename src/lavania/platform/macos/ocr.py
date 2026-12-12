"""macOS on-device OCR adapter (Apple Silicon PP-OCRv6 + Intel Apple Vision)."""

from __future__ import annotations

from ..protocols import OcrDetailedResult


class MacOcrAdapter:
    """macOS production implementation of :class:`OcrAdapter`.

    Routes through Lavania's on-device PP-OCRv6 worker on Apple Silicon and the
    Apple Vision Swift helper on Intel macOS. Never reaches the network.
    """

    def backend_name(self) -> str | None:
        from ...capture import ocr_local

        return ocr_local.runtime_backend()

    def is_available(self) -> bool:
        from ...capture import ocr_local

        return ocr_local.runtime_available()

    def warm(self, tier: str = "tiny") -> bool:
        from ...capture import ocr_local, vision_ocr

        backend = self.backend_name()
        if backend == "vision":
            return vision_ocr.warm()
        return ocr_local.warm(tier=tier)

    def recognize_detailed(
        self, image_bytes: bytes, *, tier: str = "tiny"
    ) -> OcrDetailedResult | None:
        from ...capture import ocr_local

        if not image_bytes:
            return None
        return ocr_local.recognize_detailed(image_bytes, tier=tier)

    def recognize_text(self, image_bytes: bytes, *, tier: str = "tiny") -> str | None:
        detailed = self.recognize_detailed(image_bytes, tier=tier)
        if detailed is None:
            return None
        texts, _boxes, _scores = detailed
        joined = "\n".join(line for line in texts if line)
        return joined or None
