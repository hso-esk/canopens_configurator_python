# Copyright (c) 2026
#
# Hochschule Offenburg, University of Applied Sciences
# Institute for reliable Embedded Systems
# and Communications Electronic (ivESK)
#
# This file is licensed as described in the "LICENSE" file
# included within the root folder of this work.

"""Size of the whole window: fonts and the pixel sizes laid out in code scale together"""

from __future__ import annotations

import os
import subprocess
import tkinter as tk
import tkinter.font as tkfont
from tkinter import ttk

DEFAULT_SCALE = 1.25
NAMED_FONTS = ("TkDefaultFont", "TkTextFont", "TkMenuFont", "TkHeadingFont", "TkCaptionFont", "TkSmallCaptionFont",
               "TkIconFont", "TkTooltipFont", "TkFixedFont")
DESIGN_TEXT_WIDTH = 100  # pixels of "M" * 10 in the font the pixel sizes in this GUI were chosen for

_factor = 1.0


def default_scale(env=None) -> float:
    """SPSEC_GUI_SCALE, else 1.25."""
    env = os.environ if env is None else env
    try:
        value = float(env.get("SPSEC_GUI_SCALE", ""))
    except ValueError:
        return DEFAULT_SCALE
    return value if value > 0 else DEFAULT_SCALE


def pixel_font_size(size: int, scale: float, dpi: float) -> int:
    """The new size of a named font. A negative size is in pixels: a Tk without Xft (the one of conda) has such
    fonts and ignores the screen's DPI (Xft.dpi), so that is applied here. A size in points already follows it."""
    if size < 0:
        scale *= max(1.0, dpi / 96.0)
    return (-1 if size < 0 else 1) * max(1, int(round(abs(size) * scale)))


def xft_dpi(resources: str) -> float:
    """Xft.dpi of an X resource listing (xrdb -query); 96 without one."""
    for line in resources.splitlines():
        key, _, value = line.partition(":")
        if key.strip() == "Xft.dpi":
            try:
                return float(value)
            except ValueError:
                break
    return 96.0


def _screen_dpi() -> float:
    """The DPI the desktop asks for. Tk does not report it, so xrdb does."""
    try:
        out = subprocess.run(["xrdb", "-query"], capture_output=True, text=True, timeout=2)
    except (OSError, subprocess.SubprocessError):
        return 96.0
    return xft_dpi(out.stdout)


def apply(root, scale: float) -> None:
    """Scale the named fonts of this Tk instance (call once, before any widget) and remember the factor for px()."""
    global _factor
    dpi = _screen_dpi()
    for name in NAMED_FONTS:
        try:
            f = tkfont.nametofont(name, root=root)
        except tk.TclError:  # a theme without this font
            continue
        f.configure(size=pixel_font_size(f.cget("size"), scale, dpi))
    width = tkfont.nametofont("TkDefaultFont", root=root).measure("M" * 10)
    _factor = max(1.0, width / DESIGN_TEXT_WIDTH)


def px(n: float) -> int:
    """A size in pixels that grows with the text."""
    return int(round(n * _factor))


def style(root) -> None:
    """After the theme is chosen: tree rows as high as their text, check and radio boxes as large as it."""
    line = tkfont.nametofont("TkDefaultFont", root=root).metrics("linespace")
    st = ttk.Style(root)
    st.configure("Treeview", rowheight=int(line * 1.5))
    size = max(10, int(line * 0.6))
    for name in ("TCheckbutton", "TRadiobutton"):
        st.configure(name, indicatorsize=size, indicatormargin=(2, 2, 6, 2))


def window_size(root, width: int, height: int) -> "tuple[int, int]":
    """A window size given for the small font, grown with the text but kept on the screen."""
    return (min(px(width), int(root.winfo_screenwidth() * 0.95)),
            min(px(height), int(root.winfo_screenheight() * 0.9)))


def font(widget, weight: str = "normal", factor: float = 1.0, name: str = "TkDefaultFont") -> tkfont.Font:
    """A named font, bold or not, scaled again by factor (titles, hints)."""
    f = tkfont.nametofont(name, root=widget).copy()
    f.configure(weight=weight)
    if factor != 1.0:
        size = f.cget("size")
        f.configure(size=(-1 if size < 0 else 1) * max(1, int(round(abs(size) * factor))))
    return f


def mono(widget) -> tkfont.Font:
    """The fixed-width font, for keys and listings."""
    return font(widget, name="TkFixedFont")
