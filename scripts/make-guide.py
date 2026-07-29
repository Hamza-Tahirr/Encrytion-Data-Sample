#!/usr/bin/env python3
"""
Generate docs/CV-Collector-Guide.docx.

The guide is generated from source so security guidance can change together
with the implementation and be rendered/reviewed as one reproducible artifact.

This file intentionally contains no credential, email address, encryption key,
login code, or backup contents.
"""

import os
import re
import sys

# ==========================================================================
#  RUN THIS WITH THE PROJECT .venv, NOT THE GLOBAL INTERPRETER
#
#  This project's Python dependencies live in ./.venv and are deliberately NOT
#  installed globally - global installs are what left twenty unrelated packages
#  in the user's interpreter with no requirements.txt to explain any of them.
#
#  Without this check, running the file with the global python fails at the
#  `from docx import Document` line below with a bare
#
#      ModuleNotFoundError: No module named 'docx'
#
#  and the obvious fix - `pip install python-docx` - is precisely the mistake,
#  because it silently recreates the global install. So the guard fires first and
#  names the correct command instead.
#
#  sys.prefix == sys.base_prefix is true only outside a virtual environment; both
#  venv and virtualenv set the former to the environment root. It needs no
#  dependency and no environment variable, so it cannot itself fail to import.
# ==========================================================================
if sys.prefix == sys.base_prefix:
    sys.exit(
        "\n  This is the GLOBAL Python interpreter.\n\n"
        "  Run it with the project virtual environment instead:\n\n"
        "      .venv\\Scripts\\python.exe scripts\\make-guide.py      (Windows)\n"
        "      .venv/bin/python scripts/make-guide.py               (POSIX)\n\n"
        "  If .venv does not exist yet:\n\n"
        "      python -m venv .venv\n"
        "      .venv\\Scripts\\python.exe -m pip install -r requirements.txt\n\n"
        "  Do NOT `pip install python-docx` to make this error go away - that is\n"
        "  the global install this check exists to prevent.\n"
    )

from docx import Document  # noqa: E402  - must follow the interpreter guard above
from docx.enum.table import WD_CELL_VERTICAL_ALIGNMENT, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor


# ==========================================================================
# Design system
# ==========================================================================
# Resolved preset: compact_reference_guide
#
# Shared page tokens:
#   US Letter, portrait; 1 in margins; 6.5 in / 9360 DXA content width
#   header/footer distance 0.492 in
#
# Compact reference tokens:
#   Calibri 11 pt; 6 pt after; 1.25 line spacing
#   H1 16 pt, before 18, after 10
#   H2 13 pt, before 14, after 7
#   H3 12 pt, before 10, after 5
#   list marker 0.187 in, text 0.375 in, hanging 0.188 in
#   table indent 120 DXA; cell margins 80/80/120/120 DXA
#
# Named overrides:
#   editorial_cover - a restrained centered cover for this long-form guide
#   code_block      - Consolas 9 pt with neutral fill
#   outcome_callout - restrained blue/green/amber/red operator notes

INK = RGBColor(0x0B, 0x25, 0x45)
BODY_INK = RGBColor(0x1A, 0x1C, 0x21)
MUTED = RGBColor(0x5A, 0x62, 0x6E)
ACCENT = RGBColor(0x2E, 0x74, 0xB5)
ACCENT_DARK = RGBColor(0x1F, 0x4D, 0x78)
SUCCESS = RGBColor(0x1F, 0x5D, 0x48)
CAUTION = RGBColor(0x7A, 0x5A, 0x00)
DANGER = RGBColor(0x9B, 0x1C, 0x1C)
CODE_INK = RGBColor(0x18, 0x2B, 0x3A)

TABLE_FILL = "E8EEF5"
CODE_FILL = "F2F4F7"
NOTE_FILL = "EEF4FB"
OK_FILL = "EAF6F0"
WARN_FILL = "FFF8E8"
DANGER_FILL = "FDEEEE"

PAGE_WIDTH_IN = 8.5
PAGE_HEIGHT_IN = 11.0
CONTENT_WIDTH_DXA = 9360
TABLE_INDENT_DXA = 120
CELL_TOP_DXA = 80
CELL_BOTTOM_DXA = 80
CELL_START_DXA = 120
CELL_END_DXA = 120

doc = Document()


# ==========================================================================
# Low-level Word helpers
# ==========================================================================
def _set_font(run, name="Calibri", size=None, colour=None, bold=None, italic=None):
    run.font.name = name
    rpr = run._r.get_or_add_rPr()
    rfonts = rpr.rFonts
    if rfonts is None:
        rfonts = OxmlElement("w:rFonts")
        rpr.insert(0, rfonts)
    rfonts.set(qn("w:ascii"), name)
    rfonts.set(qn("w:hAnsi"), name)
    rfonts.set(qn("w:eastAsia"), name)
    if size is not None:
        run.font.size = Pt(size)
    if colour is not None:
        run.font.color.rgb = colour
    if bold is not None:
        run.font.bold = bold
    if italic is not None:
        run.font.italic = italic


def _set_style_font(style, name, size, colour=None, bold=None):
    style.font.name = name
    style.font.size = Pt(size)
    if colour is not None:
        style.font.color.rgb = colour
    if bold is not None:
        style.font.bold = bold
    rpr = style._element.get_or_add_rPr()
    rfonts = rpr.rFonts
    if rfonts is None:
        rfonts = OxmlElement("w:rFonts")
        rpr.insert(0, rfonts)
    rfonts.set(qn("w:ascii"), name)
    rfonts.set(qn("w:hAnsi"), name)
    rfonts.set(qn("w:eastAsia"), name)


def _shade(paragraph, fill):
    ppr = paragraph._p.get_or_add_pPr()
    shd = ppr.find(qn("w:shd"))
    if shd is None:
        shd = OxmlElement("w:shd")
        ppr.append(shd)
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)


def _border(paragraph, edges=("top", "bottom", "left", "right"),
            colour="D8DCE2", size=6, space=6):
    ppr = paragraph._p.get_or_add_pPr()
    existing = ppr.find(qn("w:pBdr"))
    if existing is not None:
        ppr.remove(existing)
    borders = OxmlElement("w:pBdr")
    for edge in edges:
        element = OxmlElement(f"w:{edge}")
        element.set(qn("w:val"), "single")
        element.set(qn("w:sz"), str(size))
        element.set(qn("w:space"), str(space))
        element.set(qn("w:color"), colour)
        borders.append(element)
    ppr.append(borders)


def _keep(paragraph, next_paragraph=False):
    ppr = paragraph._p.get_or_add_pPr()
    keep_lines = OxmlElement("w:keepLines")
    keep_lines.set(qn("w:val"), "1")
    ppr.append(keep_lines)
    if next_paragraph:
        keep_next = OxmlElement("w:keepNext")
        keep_next.set(qn("w:val"), "1")
        ppr.append(keep_next)


def _no_spellcheck(run):
    rpr = run._r.get_or_add_rPr()
    no_proof = OxmlElement("w:noProof")
    no_proof.set(qn("w:val"), "1")
    rpr.append(no_proof)


def _set_repeat_table_header(row):
    trpr = row._tr.get_or_add_trPr()
    header = OxmlElement("w:tblHeader")
    header.set(qn("w:val"), "true")
    trpr.append(header)


def _set_cell_margins(cell):
    tcpr = cell._tc.get_or_add_tcPr()
    margins = tcpr.first_child_found_in("w:tcMar")
    if margins is None:
        margins = OxmlElement("w:tcMar")
        tcpr.append(margins)
    for edge, value in (
        ("top", CELL_TOP_DXA),
        ("start", CELL_START_DXA),
        ("bottom", CELL_BOTTOM_DXA),
        ("end", CELL_END_DXA),
    ):
        node = margins.find(qn(f"w:{edge}"))
        if node is None:
            node = OxmlElement(f"w:{edge}")
            margins.append(node)
        node.set(qn("w:w"), str(value))
        node.set(qn("w:type"), "dxa")


def _set_table_geometry(word_table, widths_inches):
    widths_dxa = [round(width * 1440) for width in widths_inches]
    if sum(widths_dxa) != CONTENT_WIDTH_DXA:
        raise ValueError(
            f"Table widths must total 6.5 inches / {CONTENT_WIDTH_DXA} DXA; "
            f"got {sum(widths_dxa)} DXA."
        )

    table_properties = word_table._tbl.tblPr

    table_width = table_properties.first_child_found_in("w:tblW")
    if table_width is None:
        table_width = OxmlElement("w:tblW")
        table_properties.append(table_width)
    table_width.set(qn("w:w"), str(CONTENT_WIDTH_DXA))
    table_width.set(qn("w:type"), "dxa")

    table_indent = table_properties.first_child_found_in("w:tblInd")
    if table_indent is None:
        table_indent = OxmlElement("w:tblInd")
        table_properties.append(table_indent)
    table_indent.set(qn("w:w"), str(TABLE_INDENT_DXA))
    table_indent.set(qn("w:type"), "dxa")

    layout = table_properties.first_child_found_in("w:tblLayout")
    if layout is None:
        layout = OxmlElement("w:tblLayout")
        table_properties.append(layout)
    layout.set(qn("w:type"), "fixed")

    grid = word_table._tbl.tblGrid
    for child in list(grid):
        grid.remove(child)
    for width in widths_dxa:
        column = OxmlElement("w:gridCol")
        column.set(qn("w:w"), str(width))
        grid.append(column)

    for row in word_table.rows:
        for index, cell in enumerate(row.cells):
            cell.width = Inches(widths_inches[index])
            tcpr = cell._tc.get_or_add_tcPr()
            cell_width = tcpr.first_child_found_in("w:tcW")
            if cell_width is None:
                cell_width = OxmlElement("w:tcW")
                tcpr.append(cell_width)
            cell_width.set(qn("w:w"), str(widths_dxa[index]))
            cell_width.set(qn("w:type"), "dxa")
            _set_cell_margins(cell)


def _field_page_number(run):
    begin = OxmlElement("w:fldChar")
    begin.set(qn("w:fldCharType"), "begin")
    instruction = OxmlElement("w:instrText")
    instruction.set(qn("xml:space"), "preserve")
    instruction.text = " PAGE "
    separate = OxmlElement("w:fldChar")
    separate.set(qn("w:fldCharType"), "separate")
    text = OxmlElement("w:t")
    text.text = "1"
    end = OxmlElement("w:fldChar")
    end.set(qn("w:fldCharType"), "end")
    run._r.extend((begin, instruction, separate, text, end))


# ==========================================================================
# Content builders
# ==========================================================================
def _inline(paragraph, text, size=11, colour=BODY_INK, italic=False):
    """Add **bold** and `code` fragments to a paragraph."""
    tokens = re.split(r"(\*\*[^*]+\*\*|`[^`]+`)", text)
    for token in tokens:
        if not token:
            continue
        if token.startswith("**") and token.endswith("**"):
            run = paragraph.add_run(token[2:-2])
            _set_font(run, size=size, colour=colour, bold=True, italic=italic)
        elif token.startswith("`") and token.endswith("`"):
            run = paragraph.add_run(token[1:-1])
            _set_font(run, name="Consolas", size=size - 0.8, colour=CODE_INK)
            _no_spellcheck(run)
        else:
            run = paragraph.add_run(token)
            _set_font(run, size=size, colour=colour, italic=italic)


def h1(text, page_break=True):
    paragraph = doc.add_paragraph(style="Heading 1")
    paragraph.paragraph_format.page_break_before = page_break
    paragraph.paragraph_format.keep_with_next = True
    _border(paragraph, edges=("bottom",), colour="2E74B5", size=10, space=4)
    paragraph.add_run(text)
    return paragraph


def h2(text):
    paragraph = doc.add_paragraph(style="Heading 2")
    paragraph.paragraph_format.keep_with_next = True
    paragraph.add_run(text)
    return paragraph


def h3(text):
    paragraph = doc.add_paragraph(style="Heading 3")
    paragraph.paragraph_format.keep_with_next = True
    paragraph.add_run(text)
    return paragraph


def para(text, size=11, bold=False, italic=False, colour=BODY_INK,
         space_after=6, align=None):
    paragraph = doc.add_paragraph()
    paragraph.paragraph_format.space_before = Pt(0)
    paragraph.paragraph_format.space_after = Pt(space_after)
    paragraph.paragraph_format.line_spacing = 1.25
    if align is not None:
        paragraph.alignment = align
    _inline(paragraph, text, size=size, colour=colour, italic=italic)
    if bold:
        for run in paragraph.runs:
            run.font.bold = True
    return paragraph


def bullet(text, level=0):
    style = "List Bullet" if level == 0 else "List Bullet 2"
    paragraph = doc.add_paragraph(style=style)
    paragraph.paragraph_format.space_before = Pt(0)
    paragraph.paragraph_format.space_after = Pt(4)
    paragraph.paragraph_format.line_spacing = 1.25
    _inline(paragraph, text)
    return paragraph


numbered_counter = 0


def numbered(text, restart=False):
    global numbered_counter
    if restart:
        numbered_counter = 0
    numbered_counter += 1
    paragraph = doc.add_paragraph()
    paragraph.paragraph_format.space_before = Pt(0)
    paragraph.paragraph_format.space_after = Pt(4)
    paragraph.paragraph_format.line_spacing = 1.25
    paragraph.paragraph_format.left_indent = Inches(0.375)
    paragraph.paragraph_format.first_line_indent = Inches(-0.25)
    _inline(paragraph, f"{numbered_counter}.  {text}")
    return paragraph


def code(text, caption=None):
    if caption:
        caption_paragraph = doc.add_paragraph()
        caption_paragraph.paragraph_format.space_before = Pt(6)
        caption_paragraph.paragraph_format.space_after = Pt(4)
        caption_paragraph.paragraph_format.keep_with_next = True
        run = caption_paragraph.add_run(caption)
        _set_font(run, size=9.5, colour=MUTED, bold=True)

    lines = text.strip("\n").split("\n")
    for index, line in enumerate(lines):
        paragraph = doc.add_paragraph()
        paragraph.paragraph_format.space_before = Pt(5 if index == 0 else 0)
        paragraph.paragraph_format.space_after = Pt(5 if index == len(lines) - 1 else 0)
        paragraph.paragraph_format.left_indent = Inches(0.12)
        paragraph.paragraph_format.right_indent = Inches(0.05)
        paragraph.paragraph_format.line_spacing = 1.0
        if index < len(lines) - 1:
            _keep(paragraph, next_paragraph=True)
        _shade(paragraph, CODE_FILL)
        edges = ["left", "right"]
        if index == 0:
            edges.append("top")
        if index == len(lines) - 1:
            edges.append("bottom")
        _border(paragraph, edges=tuple(edges), colour="D8DCE2", size=6, space=4)
        run = paragraph.add_run(line if line else "\u00a0")
        _set_font(run, name="Consolas", size=9, colour=CODE_INK)
        _no_spellcheck(run)


def callout(kind, title, lines):
    palette = {
        "note": (NOTE_FILL, ACCENT, "AFC7DF"),
        "ok": (OK_FILL, SUCCESS, "A8D3C0"),
        "warn": (WARN_FILL, CAUTION, "E1C77D"),
        "danger": (DANGER_FILL, DANGER, "E1A8A8"),
    }
    fill, colour, border = palette[kind]
    if not isinstance(lines, (list, tuple)):
        lines = [lines]
    content = [f"**{title}**"] + list(lines)

    for index, line in enumerate(content):
        paragraph = doc.add_paragraph()
        paragraph.paragraph_format.space_before = Pt(8 if index == 0 else 0)
        paragraph.paragraph_format.space_after = Pt(
            8 if index == len(content) - 1 else 3
        )
        paragraph.paragraph_format.left_indent = Inches(0.12)
        paragraph.paragraph_format.right_indent = Inches(0.08)
        paragraph.paragraph_format.line_spacing = 1.15
        if index < len(content) - 1:
            _keep(paragraph, next_paragraph=True)
        _shade(paragraph, fill)
        edges = ["left", "right"]
        if index == 0:
            edges.append("top")
        if index == len(content) - 1:
            edges.append("bottom")
        _border(paragraph, edges=tuple(edges), colour=border, size=8, space=5)
        _inline(paragraph, line, size=10.3, colour=colour)


def table(headers, rows, widths):
    word_table = doc.add_table(rows=1, cols=len(headers))
    word_table.style = "Table Grid"
    word_table.alignment = WD_TABLE_ALIGNMENT.LEFT
    word_table.autofit = False

    header_row = word_table.rows[0]
    _set_repeat_table_header(header_row)
    for index, value in enumerate(headers):
        cell = header_row.cells[index]
        cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
        paragraph = cell.paragraphs[0]
        paragraph.paragraph_format.space_before = Pt(2)
        paragraph.paragraph_format.space_after = Pt(2)
        paragraph.paragraph_format.line_spacing = 1.0
        _shade(paragraph, TABLE_FILL)
        run = paragraph.add_run(value)
        _set_font(run, size=9.4, colour=INK, bold=True)

    for row in rows:
        cells = word_table.add_row().cells
        for index, value in enumerate(row):
            cell = cells[index]
            cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
            paragraph = cell.paragraphs[0]
            paragraph.paragraph_format.space_before = Pt(2)
            paragraph.paragraph_format.space_after = Pt(2)
            paragraph.paragraph_format.line_spacing = 1.08
            _inline(paragraph, str(value), size=9.3)

    _set_table_geometry(word_table, widths)
    spacer = doc.add_paragraph()
    spacer.paragraph_format.space_after = Pt(2)
    return word_table


def spacer(points=6):
    paragraph = doc.add_paragraph()
    paragraph.paragraph_format.space_after = Pt(points)
    return paragraph


# ==========================================================================
# Page, styles, header and footer
# ==========================================================================
section = doc.sections[0]
section.page_width = Inches(PAGE_WIDTH_IN)
section.page_height = Inches(PAGE_HEIGHT_IN)
section.top_margin = Inches(1.0)
section.bottom_margin = Inches(1.0)
section.left_margin = Inches(1.0)
section.right_margin = Inches(1.0)
section.header_distance = Inches(0.492)
section.footer_distance = Inches(0.492)

normal = doc.styles["Normal"]
_set_style_font(normal, "Calibri", 11, colour=BODY_INK)
normal.paragraph_format.space_before = Pt(0)
normal.paragraph_format.space_after = Pt(6)
normal.paragraph_format.line_spacing = 1.25

for style_name, size, colour, before, after in (
    ("Heading 1", 16, ACCENT, 18, 10),
    ("Heading 2", 13, ACCENT, 14, 7),
    ("Heading 3", 12, ACCENT_DARK, 10, 5),
):
    style = doc.styles[style_name]
    _set_style_font(style, "Calibri", size, colour=colour, bold=True)
    style.paragraph_format.space_before = Pt(before)
    style.paragraph_format.space_after = Pt(after)
    style.paragraph_format.keep_with_next = True

for style_name in ("List Bullet", "List Bullet 2", "List Number"):
    style = doc.styles[style_name]
    _set_style_font(style, "Calibri", 11, colour=BODY_INK)
    style.paragraph_format.space_after = Pt(4)
    style.paragraph_format.line_spacing = 1.25

doc.styles["List Bullet"].paragraph_format.left_indent = Inches(0.375)
doc.styles["List Bullet"].paragraph_format.first_line_indent = Inches(-0.188)
doc.styles["List Bullet 2"].paragraph_format.left_indent = Inches(0.625)
doc.styles["List Bullet 2"].paragraph_format.first_line_indent = Inches(-0.188)
doc.styles["List Number"].paragraph_format.left_indent = Inches(0.375)
doc.styles["List Number"].paragraph_format.first_line_indent = Inches(-0.188)

header = section.header.paragraphs[0]
header.alignment = WD_ALIGN_PARAGRAPH.LEFT
header.paragraph_format.space_after = Pt(0)
header_run = header.add_run("CV Collector  |  Hardened Security & Recovery Guide")
_set_font(header_run, size=8.5, colour=MUTED)

footer = section.footer.paragraphs[0]
footer.alignment = WD_ALIGN_PARAGRAPH.RIGHT
footer.paragraph_format.space_before = Pt(0)
footer_run = footer.add_run("CV Collector  |  Page ")
_set_font(footer_run, size=8.5, colour=MUTED)
page_run = footer.add_run()
_set_font(page_run, size=8.5, colour=MUTED)
_field_page_number(page_run)


# ==========================================================================
# Editorial cover
# ==========================================================================
spacer(104)

kicker = doc.add_paragraph()
kicker.alignment = WD_ALIGN_PARAGRAPH.CENTER
kicker.paragraph_format.space_after = Pt(18)
run = kicker.add_run("OPERATOR REFERENCE")
_set_font(run, size=10.5, colour=ACCENT, bold=True)

title = doc.add_paragraph()
title.alignment = WD_ALIGN_PARAGRAPH.CENTER
title.paragraph_format.space_after = Pt(8)
run = title.add_run("CV / Resume Collector")
_set_font(run, size=30, colour=INK, bold=True)

subtitle = doc.add_paragraph()
subtitle.alignment = WD_ALIGN_PARAGRAPH.CENTER
subtitle.paragraph_format.space_after = Pt(6)
run = subtitle.add_run("Hardened Setup, Security & Recovery Guide")
_set_font(run, size=16, colour=ACCENT_DARK)

subtitle = doc.add_paragraph()
subtitle.alignment = WD_ALIGN_PARAGRAPH.CENTER
subtitle.paragraph_format.space_after = Pt(28)
run = subtitle.add_run(
    "Node.js + Express + MySQL 8 | encryption at rest | tamper-evident audit"
)
_set_font(run, size=10.5, colour=MUTED, italic=True)

callout("ok", "Implemented security posture", [
    "The long-running web server uses the exact `cv_app` table allowlist. It has "
    "no `DELETE`, `DROP`, `TRUNCATE`, `ALTER`, `CREATE`, role, wildcard, or grant "
    "delegation capability.",
    "There is **no web admin dashboard or decrypted export endpoint**. Local "
    "operator tools require the encryption key.",
    "Activity is encrypted, authenticated and chained; authorising actions fail "
    "closed when durable audit recording cannot complete.",
    "A CVBAK v2 archive seals database rows, encrypted uploads and the signed "
    "audit checkpoint. Restore is read-only by default and never executes dump "
    "SQL directly.",
])

spacer(18)
para(
    "Security hardening edition | July 2026",
    size=10,
    colour=MUTED,
    italic=True,
    align=WD_ALIGN_PARAGRAPH.CENTER,
)


# ==========================================================================
# Contents
# ==========================================================================
h1("Contents")

table(
    ["Chapter", "Purpose"],
    [
        ["1. Security outcome", "The guarantees, trust boundaries and honest limits"],
        ["2. System architecture", "Where data enters, where it is encrypted, and what is absent"],
        ["3. Database identities", "The app/admin password-vault split and exact MySQL grants"],
        ["4. Encryption model", "AES-CBC + HMAC, blind indexes and eleven HKDF sub-keys"],
        ["5. Audit trail", "Encrypted events, keyed chain, external head and fail-closed writes"],
        ["6. Login and access", "Opaque allowlist, one-time codes and encrypted dev fallback"],
        ["7. Backup and restore", "CVBAK v2, safe dry-run restore and full round-trip proof"],
        ["8. Setup runbook", "Fresh installation and safe operation of an existing deployment"],
        ["9. Verification", "Non-destructive, disposable and live-boundary test suites"],
        ["10. Operations", "Routine checks, recovery drills and incident handling"],
        ["11. Threat limitations", "What database and host administrators can still do"],
        ["12. Command reference", "The commands and files operators should actually use"],
    ],
    widths=[2.1, 4.4],
)

callout("note", "How to use this guide", [
    "Follow Chapter 8 for setup. Use Chapters 3-7 when reviewing the design. "
    "Before any risky maintenance, use the backup workflow in Chapter 7 and the "
    "verification sequence in Chapter 9.",
])


# ==========================================================================
# 1. Security outcome
# ==========================================================================
h1("1. Security outcome")

callout("ok", "The short answer", [
    "A person holding only the web application's MySQL credential cannot delete "
    "or truncate application data, cannot change the schema, and cannot delegate "
    "privileges.",
    "A database reader without the encryption key sees ciphertext and limited "
    "operational metadata, not names, email addresses, filenames, IP addresses, "
    "user agents or CV contents.",
    "A database administrator can still destroy or alter ciphertext. Encryption "
    "cannot make `DELETE`, `TRUNCATE` or disk destruction require a decryption "
    "key. The design makes tampering detectable and recovery possible when the "
    "signed checkpoint, key and backup are protected separately.",
])

h2("Trust boundaries")

table(
    ["Identity", "Capabilities", "Boundary that still matters"],
    [
        [
            "Unauthenticated browser",
            "Reach the login flow and health endpoint.",
            "Cannot reach the form or submission API without a valid session.",
        ],
        [
            "Authenticated user",
            "Open the private form and submit an allowed CV.",
            "No candidate listing, download, CSV export, delete API or admin page exists.",
        ],
        [
            "`cv_app` DB account",
            "Perform only the table operations listed in Chapter 3.",
            "Cannot `DELETE`, `TRUNCATE`, perform DDL, read another database, add a role, or grant access.",
        ],
        [
            "DB administrator without key",
            "Read metadata/ciphertext and use administrative SQL, including destructive SQL.",
            "Cannot decrypt protected values or forge valid keyed row, chain or head MACs.",
        ],
        [
            "Web-process compromise",
            "Can reach key material in process memory and exercise the app's DB permissions.",
            "Least privilege limits DB destruction, but confidentiality is lost while the process and key are compromised.",
        ],
        [
            "Host/root administrator",
            "Can read or replace application files, environment, logs and process memory.",
            "No same-host control can protect a key from the administrator of that host; off-device separation is required.",
        ],
    ],
    widths=[1.35, 2.55, 2.60],
)

h2("Three separate security jobs")

bullet("**Confidentiality:** AES-256-CBC protects fields and files; a database-only "
       "copy is unreadable without the derived encryption key.")
bullet("**Integrity:** HMAC-SHA256 authenticates rows, encrypted files, audit "
       "entries, the audit chain and CVBAK v2 archives.")
bullet("**Availability and recovery:** least-privilege grants reduce the web "
       "account's destructive reach; an off-device encrypted backup provides the "
       "recovery path for actions performed by a real administrator.")

callout("warn", "Do not merge these claims", [
    "Encryption does not stop deletion. An audit chain does not restore data. A "
    "backup does not prove history was untampered. The three controls are useful "
    "because they solve different parts of the problem.",
])


# ==========================================================================
# 2. Architecture
# ==========================================================================
h1("2. System architecture", page_break=False)

h2("Request and storage flow")

code(
    "Browser\n"
    "  -> /login and /auth/*\n"
    "  -> encrypted/HMAC allowlist + one-time-code checks\n"
    "  -> signed session cookie\n"
    "  -> private CV form\n"
    "  -> /api/submissions (login + same-origin required)\n"
    "  -> validation and file-signature checks\n"
    "  -> field/file encryption + row/file MACs\n"
    "  -> one MySQL transaction: candidate + resume + audit entry\n"
    "  -> signed external audit checkpoint\n"
    "  -> success response"
)

para(
    "A successful submission is not only a candidate row and a resume row. Its "
    "`submission.created` event is appended in the same business transaction, "
    "then the external audit head is synchronised before success is reported."
)

h2("The decrypted web surface is absent")

callout("ok", "No browser admin path", [
    "The previous `/admin` dashboard, admin JavaScript/CSS, decrypted listing, CV "
    "download API and CSV export were removed. Requests to `/admin` or "
    "`/api/admin/*` return 404 and create a security probe event.",
    "Readable data is available only through local tools such as `npm run "
    "db:show`, `npm run audit:show` and `npm run decrypt-file`. Those processes "
    "must have the encryption key; no HTTP endpoint provides the same result.",
])

h2("Persistent data")

table(
    ["Object", "Purpose", "Protection"],
    [
        [
            "`candidates`",
            "One row per email identity; encrypted name/email fields.",
            "Random IV per value, keyed email blind index, row MAC.",
        ],
        [
            "`resumes`",
            "One row per uploaded version; references a candidate.",
            "Encrypted original filename, keyed content fingerprint, row MAC.",
        ],
        [
            "`uploads/`",
            "Encrypted CV file blobs named with random stored identifiers.",
            "`CVENC\\x01` framing, random IV and HMAC before decryption.",
        ],
        [
            "`audit_log`",
            "Append-only activity and security history.",
            "Encrypted sensitive fields, row MAC and keyed chain link.",
        ],
        [
            "`audit_chain_head`",
            "Single locked DB checkpoint for serialised appends.",
            "Keyed head MAC; app can select/update but not insert/delete.",
        ],
        [
            "`logs/audit-head.json`",
            "Out-of-database checkpoint that detects a deleted audit tail.",
            "Keyed head MAC; included in CVBAK once the audit chain has an entry.",
        ],
        [
            "`logs/login-codes.enc`",
            "Development-only fallback history when SMTP is absent.",
            "Length-framed, independently encrypted/authenticated records.",
        ],
    ],
    widths=[1.75, 2.25, 2.50],
)

h2("Metadata that remains visible")

para(
    "Encryption is selective. IDs, timestamps, event types, audit outcomes, "
    "random session IDs, file sizes and some structural counters remain visible "
    "because the database must join, order, limit or operate on them. This leaks "
    "the **shape and timing** of activity, but not the protected content. Blind "
    "indexes are deterministic, so equal values can be correlated inside their "
    "own namespace; candidate-email and audit-actor indexes deliberately use "
    "different sub-keys so they are not directly comparable."
)


# ==========================================================================
# 3. Database identities
# ==========================================================================
h1("3. Database identities and exact privileges")

h2("Credential separation")

table(
    ["File", "Loaded by", "Contains"],
    [
        [
            "`.env.vault`",
            "Secure launcher; web receives app scope only",
            "`cv_app` credential, master key and runtime settings encrypted at rest",
        ],
        [
            "`.env.admin.vault`",
            "Only explicit admin-scoped maintenance/test launchers",
            "Separately encrypted MySQL administrator username and password",
        ],
        [
            "`.env` / `.env.admin`",
            "One-time initial staging only",
            "Plaintext sources deleted by the verified resumable cutover",
        ],
    ],
    widths=[1.55, 2.10, 2.85],
)

callout("danger", "The web process never receives the admin vault", [
    "The secure launcher decrypts only `.env.vault` for the long-running server. "
    "Administrator commands explicitly unlock both scopes; `DB_ADMIN_*` remains "
    "typed inside `.env.admin.vault` and is never installed in the web process.",
])

h2("The exact `cv_app` allowlist")

table(
    ["Scope", "Allowed", "Deliberately absent"],
    [
        ["`*.*`", "`USAGE` only", "All global powers; no role; no `GRANT OPTION`"],
        ["`candidates`", "`SELECT, INSERT, UPDATE`", "`DELETE`, DDL"],
        ["`resumes`", "`SELECT, INSERT`", "`UPDATE`, `DELETE`, DDL"],
        ["`audit_log`", "`SELECT, INSERT`", "`UPDATE`, `DELETE`, DDL"],
        ["`audit_chain_head`", "`SELECT, UPDATE`", "`INSERT`, `DELETE`, DDL"],
        ["`v_candidate_submissions`", "`SELECT`", "Every write operation"],
    ],
    widths=[2.15, 1.55, 2.80],
)

para(
    "MySQL implements `TRUNCATE TABLE` through the `DROP` privilege, not through "
    "`DELETE`. Since `cv_app` receives neither, it cannot use either statement. "
    "It also lacks `CREATE`, `ALTER`, `FILE`, `PROCESS`, `CREATE USER`, "
    "`SHUTDOWN`, wildcard database access and privilege delegation."
)

h2("Provision and verify")

code(
    "npm run db:app-user\n"
    "npm run db:app-user -- --apply",
    caption="Default is read-only; --apply explicitly converges MySQL on the already-sealed credential",
)

para(
    "Default `db:app-user` only verifies `SHOW GRANTS`. Explicit `--apply` uses "
    "the `cv_app` password already inside the unlocked app vault, removes every "
    "previous privilege and assigned role, applies the table allowlist, verifies "
    "it and proves a fresh app login. Neither vault is written or resealed."
)

callout("ok", "Startup enforces the same boundary", [
    "The server reads `SHOW GRANTS` before opening the HTTP port. An unexpected "
    "wildcard, role, column grant, `ALL`, `WITH GRANT OPTION`, extra privilege or "
    "missing required grant stops startup and points to `npm run db:app-user`.",
])

h2("The administrator remains an administrator")

para(
    "Nothing in this allowlist constrains a separate MySQL administrator or "
    "`root`. Maintenance commands can intentionally unlock `.env.admin.vault`. Keep that "
    "account out of the web process, protect it with the database's own access "
    "controls, and treat every destructive admin action as a backup-and-audit "
    "event."
)


# ==========================================================================
# 4. Encryption model
# ==========================================================================
h1("4. Encryption model and key separation")

h2("The construction")

table(
    ["Need", "Construction", "Reason"],
    [
        [
            "Field/file confidentiality",
            "AES-256-CBC with a fresh 16-byte IV",
            "MySQL can perform controlled `AES_DECRYPT`; repeated plaintext does not produce repeated ciphertext.",
        ],
        [
            "Stored-value integrity",
            "HMAC-SHA256, encrypt-then-MAC",
            "Tampering is rejected before decryption; row context prevents swapping values between records.",
        ],
        [
            "Search by email",
            "HMAC-SHA256 blind index of normalised email",
            "Deterministic lookup and uniqueness without storing the email as plaintext.",
        ],
        [
            "Duplicate CV detection",
            "Keyed content fingerprint",
            "Detect exact repeats without storing a public SHA-256 oracle.",
        ],
    ],
    widths=[1.65, 2.05, 2.80],
)

callout("note", "CBC is authenticated here", [
    "CBC by itself is malleable. The implementation always pairs it with a "
    "separate HMAC key and verifies the HMAC before decrypting. A raw MySQL "
    "`AES_DECRYPT` query cannot verify that HMAC and must not be treated as an "
    "integrity verdict.",
])

h2("One master key becomes eleven sub-keys")

para(
    "The authenticated app-vault payload contains one randomly generated 256-bit "
    "master key. It is decrypted only in memory. HKDF-SHA256 "
    "(RFC 5869) derives eleven independent, purpose-labelled 256-bit keys:"
)

table(
    ["Sub-key", "Purpose"],
    [
        ["Field/file encryption", "AES-256-CBC for personal fields and CV bytes"],
        ["Blind index", "Searchable candidate email index"],
        ["Row/file MAC", "Authenticates candidate rows, resume rows and CV file frames"],
        ["Fingerprint", "Keyed exact-content duplicate detection"],
        ["Session", "Signs browser session cookies"],
        ["Allowlist", "HMACs email addresses permitted to sign in"],
        ["OTP", "HMACs six-digit one-time codes"],
        ["Audit actor", "Indexes audit actors without correlating candidate indexes"],
        ["Audit chain", "Links entries and signs DB/external heads"],
        ["Backup encryption", "Encrypts CVBAK archive payloads"],
        ["Backup authentication", "Authenticates CVBAK v2 independently"],
    ],
    widths=[1.875, 4.625],
)

para(
    "A derived field-decryption key therefore does not grant the authority to "
    "forge row MACs, sign sessions, compute allowlist entries, repair the audit "
    "chain or open a backup. Key separation limits what any single exposed "
    "derived key can do."
)

h2("Safe ways to inspect data")

table(
    ["Command", "What becomes readable", "Important caution"],
    [
        [
            "`npm run db:raw`",
            "Only stored ciphertext/metadata",
            "Best proof of what a database-only reader sees",
        ],
        [
            "`npm run db:show`",
            "Candidate and resume data in the terminal",
            "Local process uses the master key and checks row integrity",
        ],
        [
            "`npm run audit:show`",
            "Actor, IP, agent and audit detail",
            "Output is personal data; do not redirect or paste casually",
        ],
        [
            "`npm run decrypt-file -- <stored-name>`",
            "One CV written to a chosen local destination",
            "The output is plaintext and needs its own retention controls",
        ],
        [
            "`npm run keygen -- --show`",
            "Prints the derived field AES key and sample SQL",
            "Use only for controlled DB inspection; query/process logs may capture the key",
        ],
    ],
    widths=[2.00, 1.95, 2.55],
)

h2("Master-key rules")

numbered("Generate a master key only for a **new empty deployment** with `npm run keygen`.", restart=True)
numbered("Store the active key outside source control and never place it in a document, chat, command-line argument or screenshot.")
numbered("Keep a recoverable copy separate from every `.cvbak`; test that the pair works on a disposable restore.")
numbered("Do not overwrite the active key. Existing rows, files, allowlist hashes, sessions, OTPs, audit evidence and backups are bound to it.")

h2("Rotation is deliberately disabled")

callout("danger", "Do not use the old --new-key workflow", [
    "`npm run key:rotate -- --help` explains the safety gate. Every non-help "
    "invocation exits before loading configuration, touching MySQL or reading/"
    "writing application files.",
    "A safe future rotation must be one offline, rollback-capable cutover covering "
    "all encrypted fields/files, MACs, fingerprints, allowlist hashes, sessions, "
    "outstanding OTPs, encrypted dev logs, audit rows, both audit heads, backups "
    "and configuration. That all-or-nothing migrator does not exist in this release.",
])


# ==========================================================================
# 5. Audit
# ==========================================================================
h1("5. Encrypted, tamper-evident audit trail", page_break=False)

h2("What is recorded")

bullet("Login-code requested, denied or delivery failed.")
bullet("Login success, bad code, locked code, expired code and other denial outcomes.")
bullet("Logout.")
bullet("Submission created or duplicate. Validation and file-signature rejections are not currently audited.")
bullet("A probe of the removed admin surface.")

para(
    "Event types come from a closed application enum, so operators do not end up "
    "with multiple spellings for the same event. Audit fields are byte-capped "
    "before encryption so an oversized user agent or detail object cannot overflow "
    "its column or silently become malformed ciphertext."
)

h2("Encrypted content versus visible shape")

table(
    ["Encrypted + authenticated", "Visible + authenticated"],
    [
        ["Actor email", "Sequence number and timestamp"],
        ["IP address", "Event type and outcome"],
        ["User agent", "Random session identifier"],
        ["Structured JSON detail", "Previous/current chain hashes and MAC fields"],
    ],
    widths=[3.25, 3.25],
)

h2("Why the chain is keyed")

code(
    "entry_hash[0] = HMAC(audit-chain-key, GENESIS || canonical_fields[0])\n"
    "entry_hash[n] = HMAC(audit-chain-key, entry_hash[n-1] || canonical_fields[n])"
)

para(
    "Delete, reorder or alter an entry and the chain stops verifying. The HMAC key "
    "matters: an administrator without it can destroy the chain but cannot "
    "recompute a replacement history that passes verification."
)

h2("Why there are two heads")

bullet("`audit_chain_head` is the single MySQL row locked with `SELECT ... FOR "
       "UPDATE`; it serialises concurrent appends and records the expected DB tail.")
bullet("`logs/audit-head.json` is a separately MACed checkpoint. It detects tail "
       "truncation, where the remaining database chain would otherwise be internally valid.")
bullet("The in-process write queue covers the database transaction **and** the "
       "external checkpoint, preventing concurrent requests from creating a harmless but fatal head lag.")

callout("warn", "The external head must actually be external to the attacker", [
    "A checkpoint on the same host helps against a database-only administrator. "
    "It does not protect against a host administrator who can read the key and "
    "rewrite both locations. Carry it inside verified off-device CVBAK archives "
    "and protect the key separately.",
])

h2("Fail-closed authorising actions")

para(
    "`audit.recordRequired()` commits an audit row and advances the signed external "
    "checkpoint. Login success is not returned and the session cookie is not "
    "issued until that operation succeeds. Submission creation includes the audit "
    "append in its DB transaction and treats checkpoint synchronisation as part of "
    "the success path. Startup also runs a full chain/head verification before "
    "opening the HTTP port."
)

callout("note", "One deliberate best-effort case", [
    "A denied probe of a route that does not exist uses best-effort recording. "
    "Failing to record that observation cannot grant access. Authentication and "
    "business actions use the required path.",
])

h2("Operator commands")

code(
    "npm run audit:verify\n"
    "npm run audit:verify -- --explain\n"
    "npm run audit:show\n"
    "npm run audit:show -- --actor person@example.com --since 2026-07-01 --sessions"
)

para(
    "`audit:verify` is read-only and exits non-zero both when tampering is found "
    "and when verification cannot be completed. `audit:show` verifies each row "
    "before decrypting it, but only a full `audit:verify` detects missing, reordered "
    "or tail-truncated entries and reconciles recorded submissions to rows/files."
)


# ==========================================================================
# 6. Login
# ==========================================================================
h1("6. Login, allowlisting and the development fallback")

h2("Opaque authorised-user list")

para(
    "`AUTHORIZED_USERS` contains keyed HMAC values, not email addresses. An empty "
    "list means nobody is allowed; it never means allow everyone. The application "
    "re-checks the allowlist on every authenticated request, so removing a hash "
    "invalidates that person's next request even if their signed cookie has not expired."
)

callout("note", "TEST_ALLOWED_EMAIL is different", [
    "That optional direct-test/SMTP convenience is a plaintext address, not an "
    "allowlist hash, but after cutover it is encrypted inside `.env.vault`. Prefer "
    "the isolated E2E's synthetic identity and leave TEST_ALLOWED_EMAIL blank in "
    "deployed configuration.",
])

code(
    "npm run vault:authorize",
    caption="The password and address are entered locally with no echo",
)

h2("One-time-code controls")

bullet("A six-digit code is generated from the operating system's cryptographic random source.")
bullet("Only a keyed HMAC of the code is kept in the challenge; comparison is constant-time.")
bullet("The code expires, has a maximum attempt count, and is destroyed when exhausted.")
bullet("Requests have per-address resend cooldown and per-IP rate limits.")
bullet("The login response does not reveal whether an address is on the allowlist.")
bullet("Successful login is audited before a signed session cookie is issued.")

h2("SMTP and the encrypted fallback")

table(
    ["Mode", "Delivery", "Disk behaviour"],
    [
        [
            "SMTP configured",
            "Code is sent through the configured mail server.",
            "Port 465 uses implicit TLS; other ports require STARTTLS with TLS 1.2+.",
        ],
        [
            "Development, no SMTP",
            "The code is printed; the recipient is deliberately not printed.",
            "An independently encrypted/authenticated frame is appended to `logs/login-codes.enc`.",
        ],
        [
            "Production, no SMTP",
            "Not allowed.",
            "The server refuses to start because console disclosure would let a console reader sign in.",
        ],
    ],
    widths=[1.45, 2.35, 2.70],
)

callout("warn", "Encrypted disk does not make the console safe", [
    "`logs/login-codes.enc` contains no plaintext recipient or code and rejects "
    "tampered/truncated frames. The live development console still prints the "
    "code. Use SMTP in production and restrict console access in development.",
])

h2("Session boundary")

para(
    "Session cookies are signed with their own HKDF sub-key, use a configured TTL "
    "and carry a `SESSION_EPOCH`. Incrementing the epoch invalidates every existing "
    "session. The protected form and submission API both require a valid session; "
    "the API additionally enforces same-origin requests."
)

callout("warn", "Single-process state", [
    "OTP challenges, cooldowns and the default rate limiter live in this process. "
    "A restart clears them and replicas do not share them. Multi-instance "
    "deployment needs a shared atomic challenge/rate-limit store and sticky or "
    "shared verification state.",
])


# ==========================================================================
# 7. Backup and restore
# ==========================================================================
h1("7. Encrypted backup and safe restore", page_break=False)

h2("CVBAK v2 contents")

table(
    ["Included", "Why it is required"],
    [
        ["Four tables", "`candidates`, `resumes`, `audit_log`, `audit_chain_head` restore one logical state"],
        ["Every encrypted upload", "Database resume rows are useless without their corresponding CV blobs"],
        ["`logs/audit-head.json`", "Included once a non-empty audit chain has a tail checkpoint"],
        ["Authenticated manifest", "Counts, inventory, hashes and source metadata detect omission/substitution"],
        ["Complete-column SQL dump", "Portable source rows; authenticated and parsed, never trusted as executable SQL"],
    ],
    widths=[1.875, 4.625],
)

para(
    "The inner container is gzipped, then sealed as `CVBAK\\x02` with the dedicated "
    "backup AES key and the dedicated backup-MAC key. A wrong key or one changed "
    "byte is rejected before any archive plaintext is trusted. Legacy CVBAK v1 "
    "archives remain decryptable, but new backups are v2. Manifest/source metadata "
    "is hidden; outer magic/version, total size, filesystem timestamps and the "
    "chosen filename remain visible."
)

h2("Create a backup")

code(
    "npm run audit:verify\n"
    "npm run db:backup\n"
    "\n"
    "# Or choose a full output filename\n"
    "npm run db:backup -- --out D:/secure-backups/cv-collector-2026-07-28.cvbak"
)

para(
    "The backup command uses a consistent single-transaction, complete-column "
    "dump of the four tables and checks a stable audit/file state around capture. "
    "It verifies row MACs, audit chain/head consistency, one-to-one resume/file "
    "inventory, encrypted file authentication and the final archive before "
    "publishing an atomic, non-overwriting output file."
)

callout("danger", "Do not substitute plaintext files", [
    "Do not use an unencrypted `.sql` dump plus an uploads `.zip` as the normal "
    "backup. That recreates the exact plaintext-at-rest exposure this design is "
    "intended to remove. Use the single verified `.cvbak` output.",
])

h2("Inspect first; write only with --apply")

code(
    "# Read-only: authenticate, decrypt, parse and validate everything\n"
    "npm run db:restore -- --file backups/name.cvbak\n"
    "\n"
    "# Applying replaces the four application tables and restores files\n"
    "# Stop every writer/replica first.\n"
    "npm run db:restore -- --file backups/name.cvbak --apply"
)

callout("note", "Correct npm option separator", [
    "With npm scripts, use one separator after the script name: `npm run "
    "db:restore -- --file backups/name.cvbak --apply`.",
])

para(
    "Restore is read-only by default. It validates the CVBAK envelope, manifest, "
    "strict table/column inventory, every row MAC, audit links/heads, every "
    "encrypted upload and each resume/file relationship. The authenticated dump "
    "SQL is **never executed**. The parser accepts only literal `INSERT ... VALUES` "
    "rows for the four known tables, normalises them to the current schema, and "
    "uses prepared statements for the destination."
)

callout("warn", "Apply-mode safeguards", [
    "Apply refuses while the configured loopback web port is listening, but it "
    "cannot discover a writer on another port/host. Files are staged, fsynced and "
    "read back before DB replacement. Database rows are restored in one transaction.",
    "MySQL and filesystem publication are not one global atomic transaction: "
    "the DB commits, files publish one by one, and the external head publishes "
    "last. A publication failure is loud and rerunnable but may leave a temporary "
    "partial file cutover.",
    "`--force` is accepted only with `--apply` and only permits replacement of an "
    "existing encrypted upload whose bytes differ. Review that condition before using it.",
])

h2("Full disposable round-trip proof")

code(
    "npm run test:backup-roundtrip -- --file backups/name.cvbak"
)

para(
    "The round-trip suite creates a cryptographically random temporary database, "
    "a random least-privilege account and a temporary project root; applies the "
    "restore; compares rows, files and the signed head byte-for-byte; runs audit "
    "verification; then removes only the validated disposable targets."
)

h2("The separation rule")

numbered("Copy the verified `.cvbak` **off the application machine**, ideally to versioned or immutable storage.", restart=True)
numbered("Store the current master key in a **different security boundary** from the archive.")
numbered("Keep at least one older verified archive; one damaged or silently overwritten file is not a backup strategy.")
numbered("Run a disposable round-trip on a schedule and after meaningful schema/security changes.")

callout("danger", "Losing either half is permanent", [
    "The `.cvbak` without the current key is intentionally unreadable. The key "
    "without the `.cvbak` cannot reconstruct deleted rows or files. Recovery "
    "requires both, obtained from separate protected locations.",
])


# ==========================================================================
# 8. Setup runbook
# ==========================================================================
h1("8. Setup and startup runbook", page_break=False)

h2("Prerequisites")

bullet("Node.js 18 or later.")
bullet("MySQL 8 reachable at the configured host/port; this project defaults to port 3307.")
bullet("`mysqldump` on `PATH` is preferred; backup has a consistent in-Node literal-row fallback.")
bullet("A writable project directory and private locations for the two vaults, temporary staging files, `uploads/`, `logs/` and `backups/`.")

h2("Fresh empty installation")

callout("danger", "Only generate a key for a new empty deployment", [
    "If this project already has encrypted rows, uploads, an audit chain or "
    "backups, preserve the existing `ENCRYPTION_KEY`. Replacing it does not rotate "
    "the data; it makes the existing data unusable.",
])

numbered("Install application dependencies.", restart=True)
code("npm install")

numbered("Create private configuration files from the examples.")
code(
    "Copy-Item .env.example .env\n"
    "Copy-Item .env.admin.example .env.admin"
)

numbered("Fill every required staging value. Put the MySQL administrator only in "
         "`.env.admin`; keep `DB_USER=cv_app` and choose the intended app password "
         "in `.env`. Explicit apply mode will make MySQL converge on that value.")

numbered("Generate one new master key, copy it directly into `.env`, and store a recovery copy separately.")
code("npm run keygen")

numbered("Seal both staging files. The hidden password is entered twice; a partial "
         "publication is resumed by rerunning this command.")
code("npm run vault:seal")

numbered("Create/update the schema, then explicitly create or re-tighten `cv_app` "
         "using the password already sealed in the app vault.")
code(
    "npm run db:setup\n"
    "npm run db:app-user -- --apply"
)

numbered("Authenticate both vaults and run the read-only grant/audit checks.")
code(
    "npm run vault:check\n"
    "npm run db:app-user\n"
    "npm run audit:verify"
)

numbered("Complete the durable plaintext cutover. If interrupted, rerun the same "
         "command; it resumes from the marker's per-source state.")
code(
    "npm run vault:cutover\n"
    "npm run vault:check"
)

numbered("After cutover, append each authorised user's opaque allowlist entry and configure SMTP for production.")
code(
    "npm run vault:authorize\n"
    "npm run mail:test"
)

numbered("Run the non-destructive and disposable verification sequence in Chapter 9.")

numbered("Start the server and read every startup line.")
code("npm start")

h2("Existing hardened installation")

numbered("Do **not** run `npm run keygen`; preserve the current key.", restart=True)
numbered("Run `npm run vault:check`, `npm run db:app-user` and `npm run audit:verify`.")
numbered("Create a fresh CVBAK v2 archive and complete its disposable round-trip.")
numbered("Run the isolated E2E suite, then start the normal server.")

h2("What startup proves before listening")

table(
    ["Check", "Failure behaviour"],
    [
        ["Required configuration and 256-bit master key", "Process exits before serving traffic"],
        ["MySQL connectivity and four required tables", "Process exits with setup guidance"],
        ["Exact `cv_app` grants", "Any excess, role, wildcard or missing grant stops startup"],
        ["Audit chain and applicable signed heads", "Fatal integrity stops startup; pristine genesis has no external head yet"],
        ["Production SMTP safety", "No SMTP in production stops startup"],
    ],
    widths=[2.65, 3.85],
)


# ==========================================================================
# 9. Verification
# ==========================================================================
h1("9. Verification and regression tests", page_break=False)

h2("Preferred sequence")

code(
    "npm run test:auth\n"
    "npm run test:backup-format\n"
    "npm run test:restore\n"
    "npm run test:security\n"
    "npm run test:rotation\n"
    "npm run test:permissions\n"
    "npm run audit:verify\n"
    "npm run test:e2e:isolated"
)

para(
    "Then create a fresh archive and run `npm run test:backup-roundtrip -- --file "
    "<path.cvbak>`. Do not rely on a historical pass count: the suite grows as "
    "regressions are added. The required result is that every current check passes."
)

h2("What each suite touches")

table(
    ["Command", "Scope and mutation boundary"],
    [
        ["`test:auth`", "Synthetic authentication/session/OTP behaviour; no production data mutation"],
        ["`test:backup-format`", "In-memory archive/container parser tests"],
        ["`test:restore`", "Synthetic in-memory restore/parser tests; does not load config, DB credentials or write files"],
        ["`test:security`", "Key separation, tamper rejection, grant parser and config-boundary tests; no live DB/environment writes"],
        ["`test:rotation`", "Proves every non-help rotation attempt refuses before touching state"],
        ["`test:permissions`", "Connects as `cv_app`; required writes are rolled back and forbidden SQL uses safe/no-row targets"],
        ["`audit:verify`", "Read-only full chain/head and submission-reference reconciliation"],
        ["`test:e2e:isolated`", "Preferred E2E: temporary project, random DB/account/key, 48-way audit probe and validated cleanup"],
        ["`test:backup-roundtrip`", "Temporary database/filesystem restore plus byte and audit verification"],
        ["`test:e2e`", "Direct suite against configured environment; not the preferred production-safety path"],
    ],
    widths=[2.00, 4.50],
)

callout("danger", "Use the isolated E2E command", [
    "`npm run test:e2e:isolated` exists specifically to keep test submissions, "
    "cleanup and destructive constraint probes away from the configured "
    "application database and files. Its disposable copy omits the legacy "
    "admin-only cascade-delete fixture because that fixture intentionally breaks "
    "audited submission reconciliation. Do not aim direct `test:e2e` at production.",
])

h2("Permission proof")

para(
    "`test:permissions` verifies the exact `SHOW GRANTS` allowlist, exercises "
    "required `SELECT`, `INSERT` and allowed `UPDATE` operations in a transaction "
    "that is rolled back, then proves denial of candidate/resume/audit deletion, "
    "forbidden updates, audit-head insertion, `DROP`, `TRUNCATE`, `ALTER`, "
    "temporary-table creation and `mysql.user` reads."
)

h2("Restore-parser proof")

para(
    "`test:restore` guards the highest-risk boundary: a backup contains SQL-like "
    "text, but restore must never turn possession of the backup key into arbitrary "
    "database-administrator execution. The suite covers strict table/column "
    "allowlisting, malformed/trailing values, manifest disagreement, archive "
    "tampering and the prepared-statement restore design."
)


# ==========================================================================
# 10. Operations
# ==========================================================================
h1("10. Operations and incident response", page_break=False)

h2("Routine operator checklist")

bullet("At startup, confirm the server reports `cv_app`, a verified audit chain and no web admin panel.")
bullet("Run `npm run audit:verify` on a schedule and alert on every non-zero exit.")
bullet("Create encrypted backups on a schedule; copy them off-device and retain versions.")
bullet("Run a disposable backup round-trip regularly, not only after an incident.")
bullet("Review `npm run audit:show -- --sessions` locally; treat its decrypted output as personal data.")
bullet("Keep `NODE_ENV=production`, SMTP, TLS/reverse-proxy trust and rate limits correct on an internet-facing host.")
bullet("Monitor disk capacity. Encryption does not help if uploads, logs or backup staging fill the disk.")

h2("Before planned maintenance")

numbered("Stop accepting writes, or stop the server if the action changes schema, restores data or touches key-bound material.", restart=True)
numbered("Run a full audit verification.")
numbered("Create a new CVBAK v2 archive and run its read-only restore inspection.")
numbered("Copy the archive off-device and complete a disposable round-trip.")
numbered("Perform the maintenance with the smallest appropriate credential.")
numbered("Re-run grant, audit, security and isolated E2E checks before reopening traffic.")

h2("If tampering or deletion is suspected")

numbered("Stop the web server so new writes do not advance or complicate the evidence.", restart=True)
numbered("Preserve the current database files, `.cvbak` archives and both audit heads as evidence; do not edit them in place.")
numbered("Run `npm run audit:verify` from a trusted application copy with the expected key and record the exact failure.")
numbered("Identify a previously verified off-device archive and inspect it with read-only `db:restore`.")
numbered("Restore into a disposable environment first; compare rows/files/head and verify the chain.")
numbered("Only then restore the intended destination with the server stopped. Run `audit:verify` before restart.")
numbered("Rotate compromised DB/application passwords and bump `SESSION_EPOCH`. Do not change `ENCRYPTION_KEY` through the disabled rotation path.")

callout("warn", "A key compromise needs a controlled migration", [
    "If an attacker obtained the master key, the existing confidentiality and "
    "keyed-integrity boundary is compromised. This release cannot safely rotate "
    "that key in place. Preserve evidence and backups, then design/test a complete "
    "offline migration or rebuild into a new deployment under a new key.",
])

h2("Intentional deletion and retention")

para(
    "The web application deliberately has no deletion capability. A legal "
    "retention or erasure request therefore needs an explicit administrator "
    "workflow: verify identity/scope, make and protect the required recovery "
    "record, remove the intended DB rows and matching encrypted files, and record "
    "the action outside the application if policy requires it."
)

callout("note", "Ordinary deletion is not secure erasure", [
    "Removing a file or row makes it unavailable through normal paths, but it "
    "does not guarantee forensic erasure from SSD wear-levelled blocks, filesystem "
    "snapshots, database redo logs or existing backups. Retention policy must cover "
    "all copies and storage-layer capabilities.",
])


# ==========================================================================
# 11. Threat limitations
# ==========================================================================
h1("11. Honest threat limitations", page_break=False)

table(
    ["Threat", "What the design does", "What it cannot promise"],
    [
        [
            "Stolen DB dump, no key",
            "Protected fields/files remain ciphertext; MAC forgery is unavailable.",
            "IDs, timestamps, sizes and activity shape remain visible.",
        ],
        [
            "Compromised `cv_app` credential",
            "Exact grants block deletion, truncation, DDL, privilege escalation and other databases.",
            "The account can still read ciphertext and perform the writes the live app genuinely needs.",
        ],
        [
            "DB administrator, no key",
            "Cannot decrypt or produce a valid replacement keyed history.",
            "Can delete/alter rows, truncate/drop tables, stop MySQL or destroy storage.",
        ],
        [
            "Host/root administrator",
            "Off-device backup/key separation can preserve a recovery source.",
            "Can capture the vault password or decrypted process memory, replace code and delete files; copied vaults alone remain password-encrypted.",
        ],
        [
            "Web-process compromise",
            "DB least privilege limits destructive SQL and audit tables are append constrained.",
            "The process requires the key to operate, so an attacker in that process can target plaintext in memory.",
        ],
        [
            "Audit tail deletion",
            "The independently MACed external head detects disagreement.",
            "A host admin with the key can replace both; same-host independence is not absolute.",
        ],
        [
            "Tampered CBC ciphertext",
            "App verifies HMAC before decrypting and refuses bad rows/files.",
            "Raw MySQL `AES_DECRYPT` cannot verify the HMAC and may emit unauthenticated garbage.",
        ],
        [
            "Lost master key",
            "Nothing bypasses the encryption.",
            "All encrypted data and CVBAK archives become permanently unrecoverable.",
        ],
        [
            "Malicious uploaded document",
            "Extension, MIME, magic bytes, size and filename are validated.",
            "The project does not replace malware scanning or sandboxed document handling.",
        ],
    ],
    widths=[1.35, 2.55, 2.60],
)

h2("The strongest accurate statement")

callout("ok", "Database-only administrator without the key", [
    "They can destroy or corrupt data, but they cannot read protected plaintext "
    "or manufacture an altered database/audit history that passes the keyed "
    "verification checks. With an off-device verified archive and separately "
    "protected key, destruction is detectable and recoverable.",
])

callout("danger", "Do not overstate this as prevention", [
    "No application-level cryptography can force MySQL `root`, an operating-system "
    "administrator or a storage administrator to retain bytes. Availability is "
    "an operational property built from separation, versioned backups, restore "
    "testing and controlled administrator access.",
])


# ==========================================================================
# 12. Command reference
# ==========================================================================
h1("12. Operator command and file reference", page_break=False)

h2("Configuration and database boundary")

table(
    ["Command", "Use"],
    [
        ["`npm run vault:seal`", "Seal or resume the one-time plaintext staging migration"],
        ["`npm run vault:seal -- --abort`", "Before cutover, remove partial encrypted artifacts for a corrected reseal"],
        ["`npm run vault:cutover`", "Durably capture, compare and delete both staging sources; resumable"],
        ["`npm run db:setup`", "Create/update schema using the encrypted admin scope"],
        ["`npm run db:app-user`", "Read-only exact-grant verification"],
        ["`npm run db:app-user -- --check`", "Read-only exact-grant verification"],
        ["`npm run db:app-user -- --apply`", "Make MySQL match the already-sealed app credential and exact grants"],
        ["`npm run db:check`", "Inspect schema, keys, indexes and encryption columns"],
        ["`npm run db:raw`", "Show stored ciphertext/metadata"],
        ["`npm run db:show`", "Decrypt and integrity-check data locally"],
        ["`npm run db:reset -- --yes`", "Destructive admin maintenance; never a routine production command"],
    ],
    widths=[2.55, 3.95],
)

h2("Authentication and audit")

table(
    ["Command", "Use"],
    [
        ["`npm run vault:authorize`", "Privately append one keyed allowlist hash"],
        ["`npm run mail:test`", "Check the configured login delivery mode"],
        ["`npm run audit:verify`", "Full read-only audit/heads/submission reconciliation"],
        ["`npm run audit:show`", "Decrypt recent audit entries locally"],
        ["`npm run audit:migrate-index -- --apply`", "One-time legacy actor-index migration; verify/backup first"],
    ],
    widths=[2.85, 3.65],
)

h2("Encryption, backup and recovery")

table(
    ["Command", "Use"],
    [
        ["`npm run keygen`", "Generate a master key for a new empty deployment only"],
        ["`npm run keygen -- --show`", "Print the derived MySQL field-decryption key; controlled use only"],
        ["`npm run key:rotate -- --help`", "Explain the deliberate fail-closed rotation gate"],
        ["`npm run decrypt-file -- --list`", "List recoverable encrypted CVs locally"],
        ["`npm run decrypt-file -- <stored-name>`", "Recover one plaintext CV locally"],
        ["`npm run db:backup`", "Create an authenticated encrypted CVBAK v2 archive"],
        ["`npm run db:restore -- --file <path>`", "Read-only full archive inspection"],
        ["`npm run db:restore -- --file <path> --apply`", "Restore with server stopped"],
        ["`npm run test:backup-roundtrip -- --file <path>`", "Prove restore in a disposable environment"],
    ],
    widths=[3.15, 3.35],
)

h2("Security regression commands")

table(
    ["Command", "Primary proof"],
    [
        ["`npm run test:auth`", "Authentication and session rules"],
        ["`npm run test:backup-format`", "Archive container parser/integrity"],
        ["`npm run test:restore`", "Strict non-executing restore parser"],
        ["`npm run test:security`", "Key separation, grants and tamper rejection"],
        ["`npm run test:permissions`", "Live least-privilege SQL boundary"],
        ["`npm run test:rotation`", "Rotation refuses without touching state"],
        ["`npm run test:e2e:isolated`", "Full disposable web/DB/filesystem behaviour"],
    ],
    widths=[2.85, 3.65],
)

h2("Files that define the design")

table(
    ["Path", "Responsibility"],
    [
        ["`src/crypto.js`", "Eleven sub-keys; fields/files/MACs/audit/backup primitives"],
        ["`src/db.js`", "Web pool and exact startup grant allowlist"],
        ["`src/audit.js`", "Encrypted append, chain/head verification and reconciliation"],
        ["`src/auth.js`", "Allowlist, OTP, fail-closed login and session gate"],
        ["`src/mailer.js`", "SMTP and encrypted development-code framing"],
        ["`src/server.js`", "Startup verification, private routes and removed-admin tripwire"],
        ["`db/01_schema.sql`", "Encrypted candidates/resumes and reporting view"],
        ["`db/02_least_privilege_user.sql`", "Non-executable reference for exact app grants"],
        ["`db/05_audit_log.sql`", "Audit tables, constraints and design rationale"],
        ["`scripts/db-backup.js`", "Stable authenticated CVBAK v2 writer"],
        ["`scripts/db-restore.js`", "Strict parser, prepared restore and staged publication"],
        ["`scripts/setup-app-user.js`", "Read-only grant check and explicit vault-aligned convergence"],
        ["`scripts/rotate-key.js`", "Fail-closed key-rotation safety gate"],
    ],
    widths=[2.45, 4.05],
)

h2("Final handover checklist")

numbered("Vault cutover is complete, the web server starts as `cv_app`, and `db:app-user` passes.", restart=True)
numbered("`audit:verify` passes; a non-empty chain has the expected external head.")
numbered("The preferred regression sequence and isolated E2E pass.")
numbered("A fresh CVBAK v2 archive passes read-only inspection and disposable round-trip.")
numbered("That archive is copied off-device; the current key is stored separately.")
numbered("No plaintext `.sql`, upload `.zip`, login-code log, decrypted export or recovered CV is being retained unintentionally.")
numbered("Operators understand that database/host administrators can still destroy data and that recovery—not impossible deletion—is the honest guarantee.")


# ==========================================================================
# Save
# ==========================================================================
out_dir = os.path.abspath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "docs")
)
os.makedirs(out_dir, exist_ok=True)
out_path = os.path.join(out_dir, "CV-Collector-Guide.docx")

core = doc.core_properties
core.title = "CV Collector - Hardened Setup, Security & Recovery Guide"
core.author = "CV Collector project documentation"
core.subject = (
    "Least-privilege MySQL, application encryption, audit integrity, "
    "encrypted backup and safe restore"
)
core.keywords = (
    "Node.js, Express, MySQL, AES-256, HMAC, audit, backup, restore, least privilege"
)
core.comments = (
    "Generated from scripts/make-guide.py. Contains no project credentials, "
    "email addresses, encryption keys or backup secrets."
)

doc.save(out_path)
print(f"Guide written to:\n  {out_path}")
print(f"Size: {os.path.getsize(out_path) / 1024:.0f} KB")
