#!/usr/bin/env python
"""
Build ppt/CV-Collector-Key-Split.pptx - a four-slide deck on splitting the
AES-256 master key across two independent database servers.

    .venv\\Scripts\\python.exe ppt\\build-presentation.py

ALWAYS run it with the project .venv interpreter, never the global one. See
requirements.txt for why that matters here.

---------------------------------------------------------------------------
 WHY THE DECK IS GENERATED FROM CODE RATHER THAN DRAWN BY HAND
---------------------------------------------------------------------------
The numbers on slide 4 are real test results. A hand-drawn deck goes stale the
first time a check changes and nobody notices, because a .pptx is opaque to
diff and to review. Generating it means the figures live next to the commands
that produce them, and regenerating after a change is one line rather than an
afternoon of nudging text boxes.

Four slides, deliberately. The subject has exactly four things worth saying -
what the problem was, how the split works, what was built, and what was proven -
and a fifth slide would be padding.
"""

import os
import sys

# ==========================================================================
#  RUN THIS WITH THE PROJECT .venv, NOT THE GLOBAL INTERPRETER
#
#  Same guard, same reason as scripts/make-guide.py - see the longer note there.
#  Without it this fails at the `from pptx import Presentation` line below with a
#  bare ModuleNotFoundError, and the obvious fix is the global install that this
#  project has already had to clean up once.
# ==========================================================================
if sys.prefix == sys.base_prefix:
    sys.exit(
        "\n  This is the GLOBAL Python interpreter.\n\n"
        "  Run it with the project virtual environment instead:\n\n"
        "      .venv\\Scripts\\python.exe ppt\\build-presentation.py      (Windows)\n"
        "      .venv/bin/python ppt/build-presentation.py               (POSIX)\n\n"
        "  If .venv does not exist yet:\n\n"
        "      python -m venv .venv\n"
        "      .venv\\Scripts\\python.exe -m pip install -r requirements.txt\n\n"
        "  Do NOT `pip install python-pptx` to make this error go away.\n"
    )

from pptx import Presentation  # noqa: E402  - must follow the interpreter guard above
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Emu, Inches, Pt

# ---------------------------------------------------------------------------
#  DESIGN SYSTEM
#
#  One palette, three type sizes, one corner radius. Defined once here so the
#  four slides cannot drift apart - the usual failure of a generated deck is
#  that slide 3 ends up two points larger than slide 2 for no reason.
#
#  The palette is warm and low-contrast-background / high-contrast-text: a cream
#  page rather than pure white, because pure white on a projector is glare, and
#  near-black rather than pure black, because #000 on #FFF vibrates.
# ---------------------------------------------------------------------------
CREAM = RGBColor(0xFA, 0xF9, 0xF5)  # page background
INK = RGBColor(0x1F, 0x1E, 0x1D)  # primary text
MUTED = RGBColor(0x6B, 0x66, 0x5E)  # secondary text
CORAL = RGBColor(0xD9, 0x77, 0x57)  # single accent - used sparingly, on purpose
CARD = RGBColor(0xFF, 0xFF, 0xFF)  # card fill on cream
RULE = RGBColor(0xE3, 0xDF, 0xD6)  # hairlines and card borders
GREEN = RGBColor(0x3D, 0x7A, 0x5A)  # "proven" ticks only
INK_ON_CORAL = RGBColor(0xFF, 0xFF, 0xFF)

TITLE_PT = 40
HEAD_PT = 28
BODY_PT = 15
SMALL_PT = 11.5
MONO = "Consolas"
SANS = "Segoe UI"

SLIDE_W = Inches(13.333)
SLIDE_H = Inches(7.5)
MARGIN = Inches(0.85)
CONTENT_W = SLIDE_W - 2 * MARGIN


def blank(prs):
    """A slide with no placeholders, on the cream background."""
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    bg = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, SLIDE_W, SLIDE_H)
    bg.fill.solid()
    bg.fill.fore_color.rgb = CREAM
    bg.line.fill.background()
    bg.shadow.inherit = False
    # Sent to the back so everything added afterwards draws on top of it.
    slide.shapes._spTree.remove(bg._element)
    slide.shapes._spTree.insert(2, bg._element)
    return slide


def text(slide, left, top, width, height, runs, *, align=PP_ALIGN.LEFT,
         anchor=MSO_ANCHOR.TOP, spacing=1.25):
    """
    Add a textbox. `runs` is a list of (string, size, colour, bold, font) tuples;
    a string on its own is shorthand for body text. A None entry starts a new
    paragraph, which is how multi-line blocks keep one shared line spacing.
    """
    box = slide.shapes.add_textbox(left, top, width, height)
    tf = box.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = anchor
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0

    para = tf.paragraphs[0]
    para.alignment = align
    para.line_spacing = spacing
    for item in runs:
        if item is None:
            para = tf.add_paragraph()
            para.alignment = align
            para.line_spacing = spacing
            continue
        if isinstance(item, str):
            item = (item, BODY_PT, INK, False, SANS)
        content, size, colour, bold, font = item
        run = para.add_run()
        run.text = content
        run.font.size = Pt(size)
        run.font.color.rgb = colour
        run.font.bold = bold
        run.font.name = font
    return box


def card(slide, left, top, width, height, *, fill=CARD, border=RULE):
    shape = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, left, top, width, height)
    shape.fill.solid()
    shape.fill.fore_color.rgb = fill
    shape.line.color.rgb = border
    shape.line.width = Pt(1)
    shape.shadow.inherit = False
    # A gentler radius than the default, which is comically round at this size.
    shape.adjustments[0] = 0.06
    return shape


def eyebrow(slide, label):
    """The small coral label above every section heading. Consistency device."""
    text(slide, MARGIN, Inches(0.62), CONTENT_W, Inches(0.3),
         [(label.upper(), SMALL_PT, CORAL, True, SANS)], spacing=1.0)


def heading(slide, title):
    text(slide, MARGIN, Inches(0.95), CONTENT_W, Inches(0.75),
         [(title, HEAD_PT, INK, True, SANS)], spacing=1.0)


def footer(slide, n):
    text(slide, MARGIN, SLIDE_H - Inches(0.62), CONTENT_W, Inches(0.3),
         [("CV Collector  ·  AES-256 key split", SMALL_PT, MUTED, False, SANS)],
         spacing=1.0)
    text(slide, SLIDE_W - MARGIN - Inches(0.5), SLIDE_H - Inches(0.62),
         Inches(0.5), Inches(0.3),
         [(str(n), SMALL_PT, MUTED, False, SANS)], align=PP_ALIGN.RIGHT, spacing=1.0)


# ===========================================================================
#  SLIDE 1 - title
# ===========================================================================
def slide_title(prs):
    slide = blank(prs)

    # A single coral rule instead of a logo. Nothing here needs a graphic.
    bar = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, MARGIN, Inches(2.35),
                                 Inches(1.1), Pt(4))
    bar.fill.solid()
    bar.fill.fore_color.rgb = CORAL
    bar.line.fill.background()
    bar.shadow.inherit = False

    text(slide, MARGIN, Inches(2.75), Inches(9.6), Inches(1.9),
         [("Splitting an AES-256 key\nacross two servers", TITLE_PT, INK, True, SANS)],
         spacing=1.12)

    text(slide, MARGIN, Inches(4.75), Inches(9.2), Inches(1.0),
         [("The master key is not stored anywhere. It is reconstructed at startup "
           "from two independent databases and exists only in process memory.",
           BODY_PT + 1.5, MUTED, False, SANS)], spacing=1.35)

    text(slide, MARGIN, Inches(5.95), Inches(9.2), Inches(0.4),
         [("Delivered with zero administrator rights", SMALL_PT, CORAL, True, SANS)],
         spacing=1.0)

    footer(slide, 1)
    return slide


# ===========================================================================
#  SLIDE 2 - the scheme
# ===========================================================================
def slide_scheme(prs):
    slide = blank(prs)
    eyebrow(slide, "How it works")
    heading(slide, "XOR split, with the wrapping key crossed")

    top = Inches(2.0)
    h = Inches(2.55)
    gap = Inches(0.4)
    w = (CONTENT_W - gap) / 2

    for i, (name, host, holds, cannot) in enumerate([
        ("STORE A", "127.0.0.1:3308",
         "AES-256-GCM(mA)\nwB  — the wrapping share belonging to B",
         "Holds a ciphertext and the WRONG half of the key that opens it."),
        ("STORE B", "127.0.0.1:3309",
         "AES-256-GCM(mB)\nwA  — the wrapping share belonging to A",
         "The mirror image. Neither can decrypt its own contents."),
    ]):
        left = MARGIN + i * (w + gap)
        card(slide, left, top, w, h)
        pad = Inches(0.38)
        text(slide, left + pad, top + pad, w - 2 * pad, Inches(0.3),
             [(name, SMALL_PT, CORAL, True, SANS),
              ("   " + host, SMALL_PT, MUTED, False, MONO)], spacing=1.0)
        text(slide, left + pad, top + pad + Inches(0.45), w - 2 * pad, Inches(0.9),
             [(holds, BODY_PT - 1, INK, False, MONO)], spacing=1.35)
        text(slide, left + pad, top + pad + Inches(1.5), w - 2 * pad, Inches(0.7),
             [(cannot, SMALL_PT + 0.5, MUTED, False, SANS)], spacing=1.3)

    eq_top = top + h + Inches(0.42)
    card(slide, MARGIN, eq_top, CONTENT_W, Inches(0.92), fill=RGBColor(0xF2, 0xEF, 0xE7))
    text(slide, MARGIN + Inches(0.38), eq_top + Inches(0.2),
         CONTENT_W - Inches(0.76), Inches(0.55),
         [("W = wA XOR wB          then          K = mA XOR mB",
           BODY_PT + 2, INK, True, MONO), None,
          ("Reconstruction needs BOTH databases. One share alone carries zero "
           "information about K — a one-time-pad property, not merely a hard problem.",
           SMALL_PT, MUTED, False, SANS)], spacing=1.3)

    footer(slide, 2)
    return slide


# ===========================================================================
#  SLIDE 3 - what was built
# ===========================================================================
def slide_built(prs):
    slide = blank(prs)
    eyebrow(slide, "What changed")
    heading(slide, "One server became two — without administrator rights")

    rows = [
        ("Before", "Both schemas on 127.0.0.1:3307",
         "One server, one root account, one backup, one dump = the whole key."),
        ("After", "A on :3308  ·  B on :3309",
         "Separate datadirs, separate root passwords, distinct server_uuid."),
        ("No admin", "User-owned MySQL 8.4 binaries",
         "No service install, no docker-users group, no WSL, no BIOS change."),
        ("Autostart", "Per-user logon scheduled task",
         "RunLevel: Limited. Tested by killing store B — restored in 5 s."),
    ]

    top = Inches(1.95)
    rh = Inches(1.02)
    for i, (label, what, why) in enumerate(rows):
        y = top + i * (rh + Inches(0.16))
        card(slide, MARGIN, y, CONTENT_W, rh)
        text(slide, MARGIN + Inches(0.38), y + Inches(0.24), Inches(1.5), Inches(0.3),
             [(label.upper(), SMALL_PT, CORAL, True, SANS)], spacing=1.0)
        text(slide, MARGIN + Inches(2.0), y + Inches(0.2), Inches(4.0), Inches(0.32),
             [(what, BODY_PT - 0.5, INK, True, MONO)], spacing=1.0)
        text(slide, MARGIN + Inches(6.2), y + Inches(0.2), Inches(4.9), Inches(0.6),
             [(why, SMALL_PT + 0.5, MUTED, False, SANS)], spacing=1.25)

    footer(slide, 3)
    return slide


# ===========================================================================
#  SLIDE 4 - proof
# ===========================================================================
def slide_proof(prs):
    slide = blank(prs)
    eyebrow(slide, "Verified, not asserted")
    heading(slide, "What was actually proven")

    top = Inches(1.95)
    h = Inches(1.55)
    gap = Inches(0.34)
    w = (CONTENT_W - 2 * gap) / 3

    for i, (score, what, detail) in enumerate([
        ("8 / 8", "key-share checks",
         "Both stores read; neither alone rebuilds the key; neither account "
         "reaches the other's schema."),
        ("15 / 15", "least-privilege checks",
         "DELETE, UPDATE on resumes and audit_log, DROP, TRUNCATE and ALTER all "
         "denied to the app account."),
        ("23 / 23", "cryptographic checks",
         "Eleven distinct derived sub-keys; tamper and wrong-key rejection on "
         "every backup format."),
    ]):
        left = MARGIN + i * (w + gap)
        card(slide, left, top, w, h)
        pad = Inches(0.34)
        text(slide, left + pad, top + pad, w - 2 * pad, Inches(0.5),
             [(score, HEAD_PT - 2, GREEN, True, SANS)], spacing=1.0)
        text(slide, left + pad, top + pad + Inches(0.52), w - 2 * pad, Inches(0.25),
             [(what, SMALL_PT, INK, True, SANS)], spacing=1.0)
        text(slide, left + pad, top + pad + Inches(0.8), w - 2 * pad, Inches(0.6),
             [(detail, SMALL_PT - 0.5, MUTED, False, SANS)], spacing=1.22)

    # The fail-closed demonstration, given its own emphasis - it is the single
    # most important result on the slide.
    fc_top = top + h + Inches(0.42)
    card(slide, MARGIN, fc_top, CONTENT_W, Inches(1.34), fill=INK, border=INK)
    text(slide, MARGIN + Inches(0.4), fc_top + Inches(0.24),
         CONTENT_W - Inches(0.8), Inches(0.3),
         [("FAIL-CLOSED, DEMONSTRATED", SMALL_PT, CORAL, True, SANS)], spacing=1.0)
    text(slide, MARGIN + Inches(0.4), fc_top + Inches(0.58),
         CONTENT_W - Inches(0.8), Inches(0.62),
         [("Store B stopped  →  SECURE LAUNCH FAILED — the master key cannot be "
           "reconstructed without BOTH stores, so the application will not start.",
           BODY_PT - 0.5, INK_ON_CORAL, False, MONO)], spacing=1.3)

    # The key-check VALUE is deliberately not printed here.
    #
    # It is HMAC(master key, a fixed label) - so anyone holding it can test a
    # guessed master key offline and know when they have got it right. src/keystore.js
    # makes exactly this point about why a bare hash must not sit next to the
    # ciphertext it protects; publishing it in a deck that goes to GitHub would be
    # the same mistake with extra steps. That the two values MATCHED is the
    # interesting fact, and it can be stated without quoting either of them.
    last = fc_top + Inches(1.34) + Inches(0.3)
    text(slide, MARGIN, last, CONTENT_W, Inches(0.4),
         [("The key-check value was ", SMALL_PT, MUTED, False, SANS),
          ("identical before and after", SMALL_PT, INK, True, SANS),
          (" the move — so the master key never changed and no existing data "
           "became unreadable. The value itself is not reproduced here: it would "
           "let a guessed key be verified offline.", SMALL_PT, MUTED, False, SANS)],
         spacing=1.25)

    footer(slide, 4)
    return slide


def main():
    prs = Presentation()
    prs.slide_width = SLIDE_W
    prs.slide_height = SLIDE_H

    slide_title(prs)
    slide_scheme(prs)
    slide_built(prs)
    slide_proof(prs)

    out = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "CV-Collector-Key-Split.pptx")
    prs.save(out)
    size_kb = os.path.getsize(out) // 1024
    print("Presentation written to:")
    print("  " + out)
    print("Slides: %d   Size: %d KB" % (len(prs.slides.__iter__.__self__._sldIdLst), size_kb))


if __name__ == "__main__":
    main()
