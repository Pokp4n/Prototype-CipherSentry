"""Bundled, allowlisted CipherSentry branding assets (M7 design handover v1.0).

Only fixed asset names are accepted; callers never pass file paths. Files are
resolved inside the package ``assets`` folder, read with a size bound, and
recoloured only to a validated ``#RRGGBB`` token. A missing or invalid asset
returns ``None`` / a null icon so callers fall back to the painted icons:
assets are presentation only and never affect monitoring, scoring or response.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
import re

from PySide6.QtCore import QByteArray
from PySide6.QtGui import QIcon
from PySide6.QtSvg import QSvgRenderer

ASSET_ROOT = Path(__file__).resolve().with_name("assets")
MAX_SVG_BYTES = 64 * 1024
DESIGN_STROKE = b"#A3B6C9"   # the single stroke colour used by every design icon
ICON_NAMES = frozenset({
    "overview", "file_activity", "security_alerts", "investigation", "learning_centre",
    "simulation_lab", "settings", "shield", "info", "warning", "check",
    "activity", "repeat", "chart", "file", "lock",
})
# Approved Sentry learning-guide poses (M7-C.2). Full-colour illustrations, never recoloured.
MASCOT_POSES = frozenset({"welcome", "teaching", "guidance", "investigating", "encouragement", "experiment"})
LOGO_SVG = "cipher_shield.svg"
LOGO_ICO = "CipherSentry.ico"
_HEX = re.compile(r"#[0-9A-Fa-f]{6}")


def _contained(path: Path) -> Path | None:
    """Resolve ``path`` and accept it only if it is a file inside ASSET_ROOT."""
    try:
        resolved = path.resolve(strict=True)
        root = ASSET_ROOT.resolve(strict=True)
    except OSError:
        return None
    if root not in resolved.parents or not resolved.is_file():
        return None
    return resolved


def icon_path(name: str) -> Path | None:
    if not isinstance(name, str) or name not in ICON_NAMES:
        return None
    return _contained(ASSET_ROOT / "icons" / f"{name}.svg")


def mascot_path(pose: str) -> Path | None:
    if not isinstance(pose, str) or pose not in MASCOT_POSES:
        return None
    return _contained(ASSET_ROOT / "mascot" / f"sentry_{pose}.svg")


def logo_svg_path() -> Path | None:
    return _contained(ASSET_ROOT / "logo" / LOGO_SVG)


def logo_ico_path() -> Path | None:
    return _contained(ASSET_ROOT / "logo" / LOGO_ICO)


def _read_svg(path: Path | None) -> bytes | None:
    if path is None:
        return None
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_SVG_BYTES + 1)
    except OSError:
        return None
    if len(data) > MAX_SVG_BYTES or not data.lstrip().startswith(b"<svg"):
        return None
    return data


@lru_cache(maxsize=128)
def icon_svg(name: str, color: str) -> bytes | None:
    """Return the named design icon recoloured to ``color``, or None."""
    if not isinstance(color, str) or not _HEX.fullmatch(color):
        return None
    data = _read_svg(icon_path(name))
    if data is None or data.count(DESIGN_STROKE) != 1:
        return None
    return data.replace(DESIGN_STROKE, color.upper().encode("ascii"))


@lru_cache(maxsize=8)
def mascot_svg(pose: str) -> bytes | None:
    """Return the named Sentry pose SVG unchanged, or None."""
    return _read_svg(mascot_path(pose))


@lru_cache(maxsize=1)
def logo_svg() -> bytes | None:
    return _read_svg(logo_svg_path())


def renderer(data: bytes | None) -> QSvgRenderer | None:
    """A valid SVG renderer for ``data``, or None."""
    if not data:
        return None
    result = QSvgRenderer(QByteArray(data))
    return result if result.isValid() else None


def app_icon() -> QIcon:
    """Window/taskbar icon: the multi-size ICO, else the logo SVG, else a null icon."""
    ico = logo_ico_path()
    if ico is not None:
        icon = QIcon(str(ico))
        if not icon.isNull() and icon.availableSizes():
            return icon
    svg = logo_svg_path()
    if svg is not None and logo_svg() is not None:
        icon = QIcon(str(svg))
        if not icon.isNull():
            return icon
    return QIcon()
