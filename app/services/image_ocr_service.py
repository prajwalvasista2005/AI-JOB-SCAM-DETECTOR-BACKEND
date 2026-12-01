from dataclasses import dataclass
import io
import logging
import threading
import warnings

from PIL import Image, ImageOps, UnidentifiedImageError

from app.core.config import settings
from app.services.scan_services import ScanValidationError

logger = logging.getLogger(__name__)
_WARNINGS_FILTER_LOCK = threading.Lock()

ALLOWED_IMAGE_MIME_TYPES: dict[str, str] = {
    "image/png": "PNG",
    "image/jpeg": "JPEG",
    "image/webp": "WEBP",
}

FORMAT_TO_MIME_TYPE: dict[str, str] = {
    "PNG": "image/png",
    "JPEG": "image/jpeg",
    "WEBP": "image/webp",
}


class ImageValidationError(ScanValidationError):
    """Base exception for image upload validation and sanitization failures."""
    pass


class UnsupportedImageFormatError(ImageValidationError):
    """Raised when an image MIME type, signature, or format is unsupported or mismatched."""
    pass


class InvalidImageError(ImageValidationError):
    """Raised when image bytes are empty, malformed, truncated, or undecodable."""
    pass


class ImageLimitError(ImageValidationError):
    """Raised when an image exceeds byte, pixel-count, dimension, or bomb limits."""
    pass


@dataclass(frozen=True, slots=True)
class SanitizedImage:
    """Validated and cleanly re-encoded in-memory image ready for OCR extraction."""
    data: bytes
    mime_type: str
    width: int
    height: int
    format_name: str


def _detect_signature_format(data: bytes) -> str | None:
    """Identifies PNG, JPEG, or WebP from leading magic bytes."""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG"
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "WEBP"
    return None


def _has_transparency(img: Image.Image) -> bool:
    """Returns True if the image carries an alpha channel or tRNS transparency metadata."""
    return "A" in img.mode or "transparency" in img.info


def _normalize_mode_for_save(img: Image.Image, target_format: str) -> Image.Image:
    """Normalizes image color mode for clean, metadata-free re-encoding."""
    if target_format == "JPEG":
        if img.mode in ("RGBA", "LA", "PA") or "transparency" in img.info:
            rgba = img.convert("RGBA")
            try:
                background = Image.new("RGB", rgba.size, (255, 255, 255))
                background.paste(rgba, mask=rgba.split()[3])
                return background
            finally:
                rgba.close()
        if img.mode != "RGB":
            return img.convert("RGB")
        return img

    if img.mode == "P":
        return img.convert("RGBA" if "transparency" in img.info else "RGB")
    if img.mode in ("L", "RGB") and "transparency" in img.info:
        # Materialize tRNS chunk transparency into an explicit alpha channel before dropping img.info.
        return img.convert("RGBA")
    if img.mode not in ("RGB", "RGBA", "L", "LA"):
        return img.convert("RGBA" if _has_transparency(img) else "RGB")
    return img


class _BoundedBytesIO(io.BytesIO):
    """In-memory byte buffer that rejects writes or truncations exceeding max_bytes."""

    def __init__(self, max_bytes: int) -> None:
        super().__init__()
        self._max_bytes = max_bytes

    def _check_limit(self, target_size: int) -> None:
        if target_size > self._max_bytes:
            max_mib = max(1, self._max_bytes // (1024 * 1024))
            raise ImageLimitError(
                f"Sanitized image exceeds maximum allowed size of {max_mib} MiB."
            )

    def write(self, b: bytes | bytearray | memoryview) -> int:
        with memoryview(b) as view:
            self._check_limit(self.tell() + len(view))
        return super().write(b)

    def writelines(self, lines) -> None:
        for line in lines:
            self.write(line)

    def truncate(self, size: int | None = None) -> int:
        target_size = self.tell() if size is None else size
        self._check_limit(target_size)
        return super().truncate(size)


def _open_image_checked(raw_bytes: bytes) -> Image.Image:
    """
    Opens an in-memory image while escalating Pillow's DecompressionBombWarning
    to an error under a lock so global warnings.filters is not mutated concurrently.
    """
    with _WARNINGS_FILTER_LOCK, warnings.catch_warnings():
        warnings.simplefilter("error", Image.DecompressionBombWarning)
        return Image.open(io.BytesIO(raw_bytes))


def validate_and_sanitize_image(
    image_bytes: bytes,
    declared_mime_type: str,
    *,
    max_bytes: int = settings.IMAGE_MAX_BYTES,
    max_pixels: int = settings.IMAGE_MAX_PIXELS,
    max_dimension: int = settings.IMAGE_MAX_DIMENSION,
) -> SanitizedImage:
    """
    Validates raw image bytes and declared MIME type strictly in memory,
    enforces size/dimension/decompression-bomb/animation limits, strips
    metadata, and re-encodes into a clean PNG, JPEG, or WebP payload.
    """
    if not isinstance(image_bytes, (bytes, bytearray)) or len(image_bytes) == 0:
        raise InvalidImageError("Uploaded image is empty.")

    if len(image_bytes) > max_bytes:
        max_mib = max(1, max_bytes // (1024 * 1024))
        raise ImageLimitError(
            f"Image exceeds maximum allowed upload size of {max_mib} MiB."
        )

    raw_bytes = image_bytes if isinstance(image_bytes, bytes) else bytes(image_bytes)

    normalized_mime = (declared_mime_type or "").lower().split(";")[0].strip()
    expected_format = ALLOWED_IMAGE_MIME_TYPES.get(normalized_mime)
    if expected_format is None:
        raise UnsupportedImageFormatError(
            "Unsupported image type. Only PNG, JPEG, and WebP images are supported."
        )

    signature_format = _detect_signature_format(raw_bytes)
    if signature_format is None:
        raise UnsupportedImageFormatError(
            "Unsupported or unrecognized image file signature. Only PNG, JPEG, and WebP images are supported."
        )

    if signature_format != expected_format:
        raise UnsupportedImageFormatError(
            "Image file content does not match the declared MIME type."
        )

    try:
        # First pass: inspect header, format, animation, dimensions, and verify integrity.
        with _open_image_checked(raw_bytes) as probe_img:
            actual_format = (probe_img.format or "").upper()
            if actual_format not in FORMAT_TO_MIME_TYPE:
                raise UnsupportedImageFormatError(
                    "Unsupported image format. Only PNG, JPEG, and WebP images are supported."
                )
            if actual_format != expected_format:
                raise UnsupportedImageFormatError(
                    "Image file content does not match the declared MIME type."
                )

            width, height = probe_img.size
            if width <= 0 or height <= 0:
                raise InvalidImageError("Image has invalid dimensions.")
            if width > max_dimension or height > max_dimension:
                raise ImageLimitError(
                    f"Image dimensions exceed maximum allowed limit of {max_dimension}px."
                )
            if width * height > max_pixels:
                raise ImageLimitError(
                    "Image resolution exceeds maximum allowed pixel limit."
                )

            if getattr(probe_img, "is_animated", False) or getattr(probe_img, "n_frames", 1) > 1:
                raise UnsupportedImageFormatError(
                    "Animated images are not supported. Please upload a static PNG, JPEG, or WebP image."
                )

            probe_img.verify()

        # Second pass: fully decode pixel data and re-encode cleanly without metadata.
        with _open_image_checked(raw_bytes) as decode_img:
            decode_img.load()
            transposed = ImageOps.exif_transpose(decode_img)
            if transposed is not decode_img:
                decode_img.close()

            try:
                final_width, final_height = transposed.size
                if final_width > max_dimension or final_height > max_dimension:
                    raise ImageLimitError(
                        f"Image dimensions exceed maximum allowed limit of {max_dimension}px."
                    )
                if final_width * final_height > max_pixels:
                    raise ImageLimitError(
                        "Image resolution exceeds maximum allowed pixel limit."
                    )

                clean_mode_img = _normalize_mode_for_save(transposed, actual_format)
                if clean_mode_img is not transposed:
                    transposed.close()

                try:
                    # Copy pixel buffer into a fresh Image to drop all info/EXIF/ICC/text chunks.
                    clean_img = Image.new(clean_mode_img.mode, clean_mode_img.size)
                    clean_img.paste(clean_mode_img)
                finally:
                    clean_mode_img.close()
            finally:
                transposed.close()

            try:
                with _BoundedBytesIO(max_bytes) as output_buf:
                    if actual_format == "JPEG":
                        clean_img.save(output_buf, format="JPEG", quality=92, optimize=True)
                    elif actual_format == "PNG":
                        clean_img.save(output_buf, format="PNG", optimize=True)
                    else:
                        clean_img.save(output_buf, format="WEBP", quality=92)

                    sanitized_bytes = output_buf.getvalue()
            finally:
                clean_img.close()

            if not sanitized_bytes:
                raise InvalidImageError("Failed to process uploaded image.")

            return SanitizedImage(
                data=sanitized_bytes,
                mime_type=FORMAT_TO_MIME_TYPE[actual_format],
                width=final_width,
                height=final_height,
                format_name=actual_format,
            )

    except ImageValidationError:
        raise
    except (Image.DecompressionBombWarning, Image.DecompressionBombError) as exc:
        logger.warning("Blocked oversized/decompression-bomb image (%s)", type(exc).__name__)
        raise ImageLimitError(
            "Image resolution exceeds maximum allowed safety limit."
        ) from exc
    except (UnidentifiedImageError, OSError, ValueError, SyntaxError, EOFError) as exc:
        logger.warning("Rejected invalid/corrupted image (%s)", type(exc).__name__)
        raise InvalidImageError(
            "Invalid or corrupted image file. Please upload a valid PNG, JPEG, or WebP image."
        ) from exc
