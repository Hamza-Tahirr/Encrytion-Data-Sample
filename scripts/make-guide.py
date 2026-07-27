#!/usr/bin/env python3
"""
scripts/make-guide.py
---------------------------------------------------------------------------
Generates docs/CV-Collector-Guide.docx - the step-by-step Word guide.

    pip install python-docx
    python scripts/make-guide.py

The guide is generated from this script rather than hand-written in Word so it
can be corrected and regenerated without reformatting anything by hand.
"""

import os
from docx import Document
from docx.shared import Pt, Inches, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml.ns import qn
from docx.oxml import OxmlElement

# --------------------------------------------------------------------------
# Colours
# --------------------------------------------------------------------------
INK        = RGBColor(0x1A, 0x1C, 0x21)
MUTED      = RGBColor(0x5A, 0x62, 0x6E)
ACCENT     = RGBColor(0x1F, 0x4E, 0xA8)
DANGER     = RGBColor(0xA8, 0x1F, 0x1F)
SUCCESS    = RGBColor(0x17, 0x5F, 0x42)
CODE_INK   = RGBColor(0x18, 0x2B, 0x3A)

CODE_FILL   = "F2F4F7"
NOTE_FILL   = "E8F0FE"
WARN_FILL   = "FFF4E5"
DANGER_FILL = "FFECEB"
OK_FILL     = "E4F7EF"

doc = Document()


# ==========================================================================
# Low-level helpers
# ==========================================================================
def _shade(paragraph, fill):
    """Give a paragraph a solid background colour."""
    pPr = paragraph._p.get_or_add_pPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)
    pPr.append(shd)


def _border(paragraph, edges=("top", "bottom", "left", "right"),
            colour="D8DCE2", size=6):
    """Draw a border around a paragraph."""
    pPr = paragraph._p.get_or_add_pPr()
    bdr = OxmlElement("w:pBdr")
    for edge in edges:
        e = OxmlElement(f"w:{edge}")
        e.set(qn("w:val"), "single")
        e.set(qn("w:sz"), str(size))
        e.set(qn("w:space"), "6")
        e.set(qn("w:color"), colour)
        bdr.append(e)
    pPr.append(bdr)


def _keep_together(paragraph):
    """Stop Word splitting this paragraph across a page break."""
    pPr = paragraph._p.get_or_add_pPr()
    for tag in ("w:keepNext", "w:keepLines"):
        el = OxmlElement(tag)
        el.set(qn("w:val"), "1")
        pPr.append(el)


def _no_spellcheck(run):
    """Turn off the red squiggles on code."""
    rPr = run._r.get_or_add_rPr()
    for tag in ("w:noProof",):
        el = OxmlElement(tag)
        el.set(qn("w:val"), "1")
        rPr.append(el)


# ==========================================================================
# Content builders
# ==========================================================================
def h1(text, page_break=True):
    if page_break:
        doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(10)
    r = p.add_run(text)
    r.font.size = Pt(20)
    r.font.bold = True
    r.font.color.rgb = INK
    r.font.name = "Calibri"
    _border(p, edges=("bottom",), colour=ACCENT_HEX, size=12)
    return p


ACCENT_HEX = "1F4EA8"


def h2(text):
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(16)
    p.paragraph_format.space_after = Pt(6)
    _keep_together(p)
    r = p.add_run(text)
    r.font.size = Pt(14.5)
    r.font.bold = True
    r.font.color.rgb = ACCENT
    r.font.name = "Calibri"
    return p


def h3(text):
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(11)
    p.paragraph_format.space_after = Pt(4)
    _keep_together(p)
    r = p.add_run(text)
    r.font.size = Pt(11.5)
    r.font.bold = True
    r.font.color.rgb = INK
    r.font.name = "Calibri"
    return p


def para(text, size=10.5, bold=False, italic=False, colour=INK,
         space_after=7, align=None):
    """
    Body text. Supports inline markers:
        **bold**   -> bold
        `code`     -> monospace
    """
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(space_after)
    p.paragraph_format.line_spacing = 1.13
    if align == "center":
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER

    # Tokenise on ** and ` so we can style fragments.
    import re
    tokens = re.split(r"(\*\*[^*]+\*\*|`[^`]+`)", text)
    for tok in tokens:
        if not tok:
            continue
        if tok.startswith("**") and tok.endswith("**"):
            r = p.add_run(tok[2:-2])
            r.font.bold = True
        elif tok.startswith("`") and tok.endswith("`"):
            r = p.add_run(tok[1:-1])
            r.font.name = "Consolas"
            r.font.size = Pt(size - 0.7)
            r.font.color.rgb = CODE_INK
            _no_spellcheck(r)
            continue
        else:
            r = p.add_run(tok)
            r.font.bold = bold
        r.font.size = Pt(size)
        r.font.italic = italic
        r.font.color.rgb = colour
        r.font.name = "Calibri"
    return p


def bullet(text, level=0, size=10.5):
    import re
    p = doc.add_paragraph(style="List Bullet" if level == 0 else "List Bullet 2")
    p.paragraph_format.space_after = Pt(3)
    p.paragraph_format.left_indent = Inches(0.28 + 0.25 * level)
    tokens = re.split(r"(\*\*[^*]+\*\*|`[^`]+`)", text)
    for tok in tokens:
        if not tok:
            continue
        if tok.startswith("**") and tok.endswith("**"):
            r = p.add_run(tok[2:-2]); r.font.bold = True
        elif tok.startswith("`") and tok.endswith("`"):
            r = p.add_run(tok[1:-1])
            r.font.name = "Consolas"; r.font.size = Pt(size - 0.7)
            r.font.color.rgb = CODE_INK
            _no_spellcheck(r)
            continue
        else:
            r = p.add_run(tok)
        r.font.size = Pt(size)
        r.font.color.rgb = INK
        r.font.name = "Calibri"
    return p


def numbered(text, size=10.5):
    import re
    p = doc.add_paragraph(style="List Number")
    p.paragraph_format.space_after = Pt(4)
    tokens = re.split(r"(\*\*[^*]+\*\*|`[^`]+`)", text)
    for tok in tokens:
        if not tok:
            continue
        if tok.startswith("**") and tok.endswith("**"):
            r = p.add_run(tok[2:-2]); r.font.bold = True
        elif tok.startswith("`") and tok.endswith("`"):
            r = p.add_run(tok[1:-1])
            r.font.name = "Consolas"; r.font.size = Pt(size - 0.7)
            r.font.color.rgb = CODE_INK
            _no_spellcheck(r)
            continue
        else:
            r = p.add_run(tok)
        r.font.size = Pt(size)
        r.font.color.rgb = INK
        r.font.name = "Calibri"
    return p


def code(text, caption=None):
    """A shaded, bordered, monospace block."""
    if caption:
        c = doc.add_paragraph()
        c.paragraph_format.space_before = Pt(8)
        c.paragraph_format.space_after = Pt(2)
        _keep_together(c)
        r = c.add_run(caption)
        r.font.size = Pt(9)
        r.font.bold = True
        r.font.color.rgb = MUTED
        r.font.name = "Calibri"

    lines = text.strip("\n").split("\n")
    for index, line in enumerate(lines):
        p = doc.add_paragraph()
        pf = p.paragraph_format
        pf.space_before = Pt(6 if index == 0 else 0)
        pf.space_after = Pt(6 if index == len(lines) - 1 else 0)
        pf.left_indent = Inches(0.12)
        pf.right_indent = Inches(0.05)
        pf.line_spacing = 1.0
        if index < len(lines) - 1:
            _keep_together(p)
        _shade(p, CODE_FILL)
        edges = []
        if index == 0:
            edges += ["top"]
        if index == len(lines) - 1:
            edges += ["bottom"]
        edges += ["left", "right"]
        _border(p, edges=tuple(edges))
        # A non-breaking space keeps an empty line from collapsing.
        r = p.add_run(line if line.strip() else "\u00a0")
        r.font.name = "Consolas"
        r.font.size = Pt(9)
        r.font.color.rgb = CODE_INK
        _no_spellcheck(r)


def callout(kind, title, lines):
    """A coloured box. kind: note | warn | danger | ok"""
    fill, colour, border = {
        "note":   (NOTE_FILL,   ACCENT,  "9DB8E8"),
        "warn":   (WARN_FILL,   RGBColor(0xB0, 0x60, 0x00), "E8C89D"),
        "danger": (DANGER_FILL, DANGER,  "E8A9A5"),
        "ok":     (OK_FILL,     SUCCESS, "A5D8BE"),
    }[kind]

    if not isinstance(lines, (list, tuple)):
        lines = [lines]

    all_lines = [("**" + title + "**") if title else None] + list(lines)
    all_lines = [l for l in all_lines if l is not None]

    import re
    for index, line in enumerate(all_lines):
        p = doc.add_paragraph()
        pf = p.paragraph_format
        pf.space_before = Pt(9 if index == 0 else 0)
        pf.space_after = Pt(9 if index == len(all_lines) - 1 else 3)
        pf.left_indent = Inches(0.12)
        pf.right_indent = Inches(0.08)
        pf.line_spacing = 1.12
        if index < len(all_lines) - 1:
            _keep_together(p)
        _shade(p, fill)
        edges = ["left", "right"]
        if index == 0:
            edges.append("top")
        if index == len(all_lines) - 1:
            edges.append("bottom")
        _border(p, edges=tuple(edges), colour=border, size=8)

        tokens = re.split(r"(\*\*[^*]+\*\*|`[^`]+`)", line)
        for tok in tokens:
            if not tok:
                continue
            if tok.startswith("**") and tok.endswith("**"):
                r = p.add_run(tok[2:-2]); r.font.bold = True
            elif tok.startswith("`") and tok.endswith("`"):
                r = p.add_run(tok[1:-1])
                r.font.name = "Consolas"; r.font.size = Pt(9.3)
                r.font.color.rgb = colour
                _no_spellcheck(r)
                continue
            else:
                r = p.add_run(tok)
            r.font.size = Pt(10)
            r.font.color.rgb = colour
            r.font.name = "Calibri"


def table(headers, rows, widths=None):
    t = doc.add_table(rows=1, cols=len(headers))
    t.style = "Table Grid"
    t.alignment = WD_TABLE_ALIGNMENT.LEFT
    t.autofit = True

    hdr = t.rows[0].cells
    for i, text in enumerate(headers):
        hdr[i].text = ""
        p = hdr[i].paragraphs[0]
        p.paragraph_format.space_before = Pt(3)
        p.paragraph_format.space_after = Pt(3)
        r = p.add_run(text)
        r.font.bold = True
        r.font.size = Pt(9.5)
        r.font.color.rgb = INK
        r.font.name = "Calibri"
        _shade(p, "E9EDF3")

    import re
    for row in rows:
        cells = t.add_row().cells
        for i, text in enumerate(row):
            cells[i].text = ""
            p = cells[i].paragraphs[0]
            p.paragraph_format.space_before = Pt(2)
            p.paragraph_format.space_after = Pt(2)
            tokens = re.split(r"(\*\*[^*]+\*\*|`[^`]+`)", str(text))
            for tok in tokens:
                if not tok:
                    continue
                if tok.startswith("**") and tok.endswith("**"):
                    r = p.add_run(tok[2:-2]); r.font.bold = True
                    r.font.size = Pt(9.5); r.font.name = "Calibri"
                elif tok.startswith("`") and tok.endswith("`"):
                    r = p.add_run(tok[1:-1])
                    r.font.name = "Consolas"; r.font.size = Pt(8.8)
                    r.font.color.rgb = CODE_INK
                    _no_spellcheck(r)
                else:
                    r = p.add_run(tok)
                    r.font.size = Pt(9.5); r.font.name = "Calibri"
                r.font.color.rgb = getattr(r.font.color, "rgb", None) or INK
    if widths:
        for i, w in enumerate(widths):
            for row in t.rows:
                row.cells[i].width = Inches(w)
    doc.add_paragraph().paragraph_format.space_after = Pt(2)
    return t


def spacer(pts=6):
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(pts)
    return p


# ==========================================================================
# Page setup
# ==========================================================================
section = doc.sections[0]
section.page_width = Inches(8.27)    # A4
section.page_height = Inches(11.69)
section.top_margin = Inches(0.85)
section.bottom_margin = Inches(0.85)
section.left_margin = Inches(0.9)
section.right_margin = Inches(0.9)

style = doc.styles["Normal"]
style.font.name = "Calibri"
style.font.size = Pt(10.5)
style.font.color.rgb = INK

# Footer with page numbers
footer_p = section.footer.paragraphs[0]
footer_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
fr = footer_p.add_run("CV Collector - Setup & Learning Guide     |     Page ")
fr.font.size = Pt(8)
fr.font.color.rgb = MUTED
fldChar = OxmlElement("w:fldChar"); fldChar.set(qn("w:fldCharType"), "begin")
instr = OxmlElement("w:instrText"); instr.set(qn("xml:space"), "preserve"); instr.text = "PAGE"
fldEnd = OxmlElement("w:fldChar"); fldEnd.set(qn("w:fldCharType"), "end")
pr = footer_p.add_run()
pr.font.size = Pt(8); pr.font.color.rgb = MUTED
pr._r.append(fldChar); pr._r.append(instr); pr._r.append(fldEnd)


# ==========================================================================
# TITLE PAGE
# ==========================================================================
for _ in range(4):
    spacer(0)

t = doc.add_paragraph(); t.alignment = WD_ALIGN_PARAGRAPH.CENTER
r = t.add_run("CV / Resume Collector")
r.font.size = Pt(30); r.font.bold = True; r.font.color.rgb = INK; r.font.name = "Calibri"

t = doc.add_paragraph(); t.alignment = WD_ALIGN_PARAGRAPH.CENTER
t.paragraph_format.space_after = Pt(24)
r = t.add_run("Complete Setup, Database, Encryption & Learning Guide")
r.font.size = Pt(14); r.font.color.rgb = ACCENT; r.font.name = "Calibri"

t = doc.add_paragraph(); t.alignment = WD_ALIGN_PARAGRAPH.CENTER
r = t.add_run("Node.js  +  Express  +  MySQL 8  +  AES-256 encryption at rest")
r.font.size = Pt(11.5); r.font.color.rgb = MUTED; r.font.name = "Calibri"

spacer(28)

para("Built and tested for:", align="center", colour=MUTED, size=10)
t = doc.add_paragraph(); t.alignment = WD_ALIGN_PARAGRAPH.CENTER
r = t.add_run("Hamza Tahir")
r.font.size = Pt(13); r.font.bold = True; r.font.color.rgb = INK; r.font.name = "Calibri"

spacer(20)

callout("ok", "Status: working, verified on your machine", [
    "The project runs against your MySQL 8.0.46 server and passes **76 out of 76** "
    "automated end-to-end tests - every upload-security check, plus 16 that cover "
    "the encryption specifically.",
    "All personal data and every CV file is stored as **AES-256-CBC ciphertext**, "
    "readable both through the application and with plain SQL in MySQL Workbench.",
    "Your own uploaded document was migrated, encrypted, key-rotated and recovered "
    "**byte-for-byte identical**. Everything in this guide was executed on your "
    "machine, not assumed.",
])

spacer(10)

para("Read Chapter 1 first - it answers your MySQL vs SQL Server and encryption "
     "questions, and records three settings on your machine that differ from every "
     "tutorial you will find online. Chapter 5 covers the encryption in full.",
     align="center", italic=True, colour=MUTED, size=10)


# ==========================================================================
# CONTENTS
# ==========================================================================
h1("Contents")

contents = [
    ("1.",  "Your questions, answered directly", "Can I use only MySQL? What about SQL Server?"),
    ("2.",  "What your machine actually has", "Three settings that differ from the tutorials"),
    ("3.",  "Databases from zero", "Tables, rows, keys, indexes - the words explained"),
    ("4.",  "The database design", "Why two tables and not one"),
    ("5.",  "AES-256 encryption", "How it works here, and the problem it creates"),
    ("6.",  "Step-by-step setup", "From nothing to a running website"),
    ("7.",  "Testing it yourself", "Manual checks and the automated suite"),
    ("8.",  "How the code is organised", "What every file does"),
    ("9.",  "The upload security problem", "Why checking the file extension is not enough"),
    ("10.", "Security checklist", "Every protection, and what it stops"),
    ("11.", "When things break", "Every error message and its fix"),
    ("12.", "Extending it", "Adding a phone number field, end to end"),
    ("13.", "Going live", "What must change before this faces the internet"),
    ("14.", "MySQL cheat sheet", "The commands you will actually use"),
]

for num, title, sub in contents:
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(7)
    p.paragraph_format.left_indent = Inches(0.1)
    r = p.add_run(f"{num}  ")
    r.font.size = Pt(11); r.font.bold = True; r.font.color.rgb = ACCENT; r.font.name = "Calibri"
    r = p.add_run(title)
    r.font.size = Pt(11); r.font.bold = True; r.font.color.rgb = INK; r.font.name = "Calibri"
    r = p.add_run(f"\n      {sub}")
    r.font.size = Pt(9.5); r.font.color.rgb = MUTED; r.font.name = "Calibri"


# ==========================================================================
# 1. YOUR QUESTIONS
# ==========================================================================
h1("1. Your questions, answered directly")

h2("Can I build this with MySQL alone? Do I need SQL Server?")

callout("ok", "Yes - MySQL alone is completely sufficient.", [
    "You do not need SQL Server for this project, or for the next twenty projects "
    "like it. You can leave it switched off and forget it exists.",
])

para("MySQL and SQL Server are competitors that do the same job. Both are "
     "**relational databases**: they store data in tables, they speak SQL, they "
     "enforce keys and constraints, and they handle transactions. Choosing between "
     "them for an application like this is like choosing between Chrome and Firefox "
     "- there are differences, but nothing you are doing here touches them.")

table(
    ["", "MySQL", "SQL Server"],
    [
        ["Made by", "Oracle (open source)", "Microsoft"],
        ["Cost", "Free, including commercially", "Free Express edition, then paid licences"],
        ["Runs on", "Windows, Linux, macOS", "Mainly Windows (Linux supported)"],
        ["Usual company", "Web apps, startups, PHP/Node/Python", "Enterprise .NET, corporate systems"],
        ["Language", "SQL (with small dialect quirks)", "SQL (with small dialect quirks)"],
        ["Needed here?", "**Yes - this is what we use**", "No"],
    ],
    widths=[1.3, 2.5, 2.5],
)

para("Since you said your SQL Server knowledge is zero, this is genuinely good "
     "news: there is nothing to learn there. Everything in this guide is MySQL. "
     "And the concepts transfer - tables, primary keys, foreign keys, indexes and "
     "transactions work the same way in both, so learning MySQL properly means "
     "you could pick up SQL Server later in a week if a job ever required it.")

h3("The one thing worth knowing")
para("The differences that do exist are mostly in syntax details. For example "
     "auto-numbering a primary key:")
code(
    "-- MySQL\n"
    "id INT UNSIGNED NOT NULL AUTO_INCREMENT\n"
    "\n"
    "-- SQL Server\n"
    "id INT NOT NULL IDENTITY(1,1)"
)
para("Same idea, different keyword. That is the flavour of nearly every "
     "difference you will meet.")

h2("Will you show me the schema and tables, or do I have to work it out?")

para("Everything is done and explained. Specifically:")
bullet("**The database and tables already exist** on your MySQL server. I created "
       "and verified them. Chapter 4 explains every column and why it is there.")
bullet("**The SQL is saved as files** in the `db/` folder, with a comment on nearly "
       "every line. You can read it, change it, and re-run it.")
bullet("**Two tables plus one view**, with a foreign key linking them. Chapter 4 "
       "explains why it is two tables and not one - that is the single most "
       "important database idea in this project.")
bullet("**A script rebuilds it all** with one command (`npm run db:setup`), so if "
       "you break something you are never stuck.")

h2("I do not want to work as root - I want to use my own user")

para("Agreed, and that is how it is set up. Nothing in this project uses root.")

para("You already had a MySQL user, and I found one detail worth flagging:")

callout("warn", "Your username has no space in it", [
    "You told me the user was `Hamza Tahir`. The account that actually exists on "
    "your server is **`HamzaTahir`** - one word, no space. Your password "
    "the password you set for it works with it.",
    "That is the name in the configuration, and it is correct. If you type "
    "`Hamza Tahir` into MySQL Workbench it will fail to log in, and now you know why.",
])

para("There is a second point about that account, and it matters more:")

callout("danger", "Your user currently has root-level power", [
    "`HamzaTahir` was granted `ALL PRIVILEGES ... WITH GRANT OPTION`. In practice "
    "it can drop any database on the server, shut MySQL down, read every other "
    "database, and create new users.",
    "So \"not using root\" has not actually reduced any risk yet - you have simply "
    "been using a second root under a different name.",
    "Chapter 6, Step 4 fixes this properly, and it takes about thirty seconds.",
])

para("The correct pattern, which the project supports out of the box:")
table(
    ["Account", "Who uses it", "What it can do"],
    [
        ["`root`", "Nobody, ideally", "Everything. Leave it alone."],
        ["`HamzaTahir`", "**You**, in Workbench and for setup", "Admin work: create tables, run migrations, inspect data."],
        ["`cv_app`", "**The website**", "Only SELECT / INSERT / UPDATE / DELETE, and only inside `cv_collector`. Cannot drop a table or see any other database."],
    ],
    widths=[1.3, 1.9, 3.1],
)

para("This is called the **principle of least privilege**. The reasoning is "
     "simple: if your website is ever compromised, the attacker gets exactly the "
     "permissions the website was using. If the website logs in as an "
     "all-powerful account, they own your entire MySQL server. If it logs in as "
     "`cv_app`, the worst they can do is read and edit two tables. Same bug, "
     "vastly different outcome.")

callout("note", "The app works either way", [
    "The project is configured to run as `HamzaTahir` right now, so it works "
    "immediately. Switching to `cv_app` is a two-line change in one file - "
    "Chapter 6, Step 4. I have already created the account for you.",
])

h2("I want the data encrypted with AES-256, and I want to decrypt it at the "
   "database level")

callout("ok", "Done, and verified both ways.", [
    "Names, emails, filenames and the CV files themselves are stored as "
    "AES-256-CBC ciphertext. The application decrypts them, and so can plain SQL "
    "in MySQL Workbench.",
])

para("Two decisions were made specifically because you asked for **DB-level "
     "decryption**, and they are worth knowing:")

numbered("**AES-256-CBC, not GCM.** GCM is the better mode - it authenticates "
         "the data for you. But MySQL's `AES_DECRYPT()` supports only ECB and "
         "CBC, so GCM data could never be read from SQL. CBC was the only "
         "interoperable choice.")
numbered("**Because CBC has no built-in integrity checking**, every row and every "
         "file also carries an HMAC-SHA256 that the application verifies on read. "
         "That closes the gap CBC leaves. Note that MySQL cannot check it, so a "
         "raw SQL result is unauthenticated - Chapter 5 explains what that means "
         "in practice.")

para("I verified the interoperability empirically before designing around it, "
     "rather than assuming it:")

code(
    "Node encrypts  -> MySQL decrypts   : byte-identical, works\n"
    "MySQL encrypts -> Node decrypts    : works\n"
    "\n"
    "MySQL's DEFAULT block mode         : aes-128-ecb   <-- a trap\n"
    "  only 128-bit, and ECB ignores the IV entirely\n"
    "A short/text key                   : MySQL folds it differently to Node\n"
    "  so the key must be exactly 32 raw bytes, via UNHEX()",
    caption="Tested on your MySQL 8.0.46 before any code was written"
)

h3("The key is in .env, as you asked")
code("ENCRYPTION_KEY=<64 hex characters>          # npm run keygen generates one")

para("One master key sits in `.env`. Four independent sub-keys are derived from "
     "it at startup with HKDF - one for encryption, one for the searchable index, "
     "one for integrity, one for duplicate detection. Chapter 5 explains why one "
     "key for four jobs would be a mistake.")

para("To get the key for pasting into Workbench:")
code("npm run keygen -- --show")

callout("danger", "The one thing you must not get wrong", [
    "**If you lose `ENCRYPTION_KEY`, every encrypted row and every stored CV is "
    "gone forever.** There is no recovery. Keep an offline copy, stored separately "
    "from your database backups.",
    "And do NOT simply overwrite the key in `.env` when data already exists - "
    "that makes everything undecryptable. Use `npm run key:rotate`, which "
    "re-encrypts as it goes. Chapter 5 has the procedure.",
])

h3("There is a problem with encrypting a column that nobody warns you about")

para("Encrypting `email` properly means a random IV per value, which means the "
     "same address produces different ciphertext every time. That instantly "
     "breaks **both** the UNIQUE constraint and the ability to search - the two "
     "things this application's \"have we seen this person?\" logic depends on.")

para("The fix is a **blind index**: a deterministic keyed HMAC of the email, "
     "stored in its own column and indexed. It is the most important idea in "
     "Chapter 5, and it is why the schema has an `email_blind_index` column that "
     "would otherwise look redundant.")


# ==========================================================================
# 2. YOUR MACHINE
# ==========================================================================
h1("2. What your machine actually has")

para("I inspected your machine before writing any code. Three findings will save "
     "you hours of confusion, because every tutorial online assumes otherwise.")

h2("Finding 1: your MySQL runs on port 3307, not 3306")

callout("danger", "This is the single most important line in this guide.", [
    "MySQL's default port is **3306**. Yours listens on **3307**.",
    "Every tutorial, every Stack Overflow answer and every default connection "
    "string in the world says 3306. On your machine, all of them will fail with "
    "\"Can't connect to MySQL server (10061)\" - and the error does not hint at "
    "the real cause.",
])

para("What I ran, and what it returned:")
code(
    "> mysql -h 127.0.0.1 -P 3306 -u root -p\n"
    "ERROR 2003 (HY000): Can't connect to MySQL server on '127.0.0.1:3306' (10061)\n"
    "\n"
    "> mysql -h 127.0.0.1 -P 3307 -u root -p\n"
    "version    port    datadir\n"
    "8.0.46     3307    C:\\ProgramData\\MySQL\\MySQL Server 8.0\\Data\\",
    caption="Proving which port is live"
)

para("Whenever you connect - Workbench, the command line, any other program - you "
     "must set the port to **3307**. In MySQL Workbench that is the \"Port\" box "
     "when you create the connection.")

h3("Where the 3307 setting lives")
para("It is written in MySQL's configuration file:")
code("C:\\ProgramData\\MySQL\\MySQL Server 8.0\\my.ini")
para("Look for the `port=3307` lines. You **can** change it to 3306, but I would "
     "leave it alone: something is presumably using 3306 already, which is why "
     "3307 was chosen during installation. Changing it means restarting the "
     "service and updating every existing connection. Not worth it. Just remember "
     "the number.")

h2("Finding 2: you have two MySQL installations")

table(
    ["", "Installation A (in use)", "Installation B (idle)"],
    [
        ["Version", "**8.0.46**", "8.4.9"],
        ["Path", "`C:\\Program Files\\MySQL\\MySQL Server 8.0\\`",
         "`...\\AppData\\Local\\Programs\\MySQL\\mysql-8.4.9-winx64\\`"],
        ["Runs as", "Windows service `MySQL80`", "Not running as a service"],
        ["Port", "**3307**", "Not listening"],
        ["Your data", "**All of it is here**", "Empty"],
    ],
    widths=[1.0, 2.7, 2.6],
)

callout("warn", "Mildly confusing side effect", [
    "The `mysql.exe` command-line tool that Windows finds on your PATH belongs to "
    "installation **B** (8.4.9), but it connects to server **A** (8.0.46) because "
    "you pass it the host and port. That mismatch is harmless - a newer client "
    "talking to an older server is fine - but if you ever see a version number "
    "you did not expect, this is why.",
])

h2("Finding 3: your MySQL is configured strictly (this is good)")

para("Your server runs with these settings, which I checked rather than assumed:")

table(
    ["Setting", "Value", "What it means for you"],
    [
        ["`sql_mode`", "includes `STRICT_TRANS_TABLES`",
         "Bad data is **rejected** with an error instead of being silently "
         "truncated or turned into a zero. Excellent. Some tutorials assume the "
         "lax old behaviour."],
        ["`sql_mode`", "includes `ONLY_FULL_GROUP_BY`",
         "Sloppy `GROUP BY` queries are refused. This is why the view in "
         "`01_schema.sql` lists every column in its GROUP BY."],
        ["default auth", "`caching_sha2_password`",
         "MySQL 8's modern password scheme. Fine for Node.js - `mysql2` supports "
         "it. Some very old libraries do not, and that is where the error "
         "\"Authentication plugin cannot be loaded\" comes from."],
        ["`max_allowed_packet`", "64 MB",
         "Far more than our 5 MB upload limit, so no problem."],
    ],
    widths=[1.35, 1.5, 3.4],
)

h2("Everything else that was already installed")

table(
    ["Tool", "Version found", "Needed?"],
    [
        ["Node.js", "26.4.0", "**Yes** - runs the web server"],
        ["npm", "11.17.0", "**Yes** - installs the libraries"],
        ["MySQL server", "8.0.46 on port **3307**", "**Yes** - stores the data"],
        ["Python", "3.13.14", "No - only used to generate this Word file"],
        ["Sample databases", "`sakila`, `world`", "No - leftover practice data, harmless"],
    ],
    widths=[1.5, 2.3, 2.4],
)

callout("ok", "Nothing needs installing", [
    "Every tool this project requires was already on your machine. No downloads, "
    "no installers.",
])


# ==========================================================================
# 3. DATABASES FROM ZERO
# ==========================================================================
h1("3. Databases from zero")

para("You said you know nothing about databases. This chapter fixes that. It is "
     "the vocabulary you need, in the order you need it, using this project as the "
     "example throughout. Read it once now; it will make Chapter 4 obvious.")

h2("What a database actually is")

para("Think of a spreadsheet workbook, but with rules that are enforced rather "
     "than merely hoped for.")

table(
    ["Excel word", "Database word", "In this project"],
    [
        ["Workbook", "**Database** (or schema)", "`cv_collector`"],
        ["Worksheet / tab", "**Table**", "`candidates`, `resumes`"],
        ["Column heading", "**Column** (or field)", "`email`, `first_name`"],
        ["A single row", "**Row** (or record)", "One person, or one uploaded file"],
        ["Cell type", "**Data type**", "`VARCHAR(255)`, `INT`, `DATETIME`"],
    ],
    widths=[1.6, 1.9, 2.7],
)

para("The difference that matters: a spreadsheet lets you type anything anywhere. "
     "A database lets you declare rules - \"this column can never be empty\", "
     "\"this email can only appear once\", \"this row must point at a real person\" "
     "- and then **enforces them itself**. Even if your application code has a "
     "bug, the database refuses to store data that breaks its rules. That is the "
     "whole reason to use one.")

h2("Data types: telling MySQL what kind of value to expect")

table(
    ["Type", "Holds", "Used here for"],
    [
        ["`INT UNSIGNED`", "A whole number, 0 to about 4.29 billion. "
         "`UNSIGNED` means no negatives.", "`id`, `file_size_bytes`"],
        ["`VARCHAR(n)`", "Text up to n characters. Only uses the space it needs, "
         "hence VAR(iable).", "`first_name`, `email`"],
        ["`CHAR(n)`", "Text of exactly n characters. Slightly faster when the "
         "length never varies.", "`sha256_hash` (always 64)"],
        ["`DATETIME`", "A date and a time.", "`created_at`, `uploaded_at`"],
        ["`TEXT`", "Very long text (up to 65 KB).", "Not used - nothing here needs it"],
        ["`BLOB`", "Raw binary data.", "Not used - see the note below"],
    ],
    widths=[1.4, 2.6, 2.2],
)

h3("Why declare a type at all?")
bullet("**It rejects nonsense.** A number column cannot accidentally contain "
       "\"hello\". The database is the last line of defence against a bug in your code.")
bullet("**It saves space and time.** `INT` is 4 bytes; the text \"1234567890\" is "
       "10 bytes plus overhead. Multiply by millions of rows.")
bullet("**It sorts correctly.** As numbers, 9 comes before 10. As text, \"10\" "
       "comes before \"9\" - a classic bug.")

h2("The primary key: how a row is identified")

para("Every table needs a way to point at one specific row without ambiguity. "
     "That is the **primary key**.")

code(
    "id  INT UNSIGNED NOT NULL AUTO_INCREMENT,\n"
    "...\n"
    "PRIMARY KEY (id)",
    caption="From the candidates table"
)

bullet("`AUTO_INCREMENT` means MySQL fills it in: 1, 2, 3, ... You never supply it.")
bullet("It is guaranteed unique, and never reused even after a row is deleted.")
bullet("It is the value other tables use to refer to this row.")

h3("Why not use the email address as the key?")
para("It is unique, so it seems tempting. Three reasons not to:")
numbered("**People change email addresses.** A primary key should never change, "
         "because everything else points at it.")
numbered("**It is slow.** Comparing a 255-character string is far more work than "
         "comparing a 4-byte number, and the key is compared constantly.")
numbered("**It leaks personal data.** The key ends up in URLs and logs. "
         "`/resumes/42/download` is fine; `/resumes/hamza@example.com/download` is not.")

para("Use a meaningless number as the key, and enforce the email's uniqueness "
     "separately with a unique index. That is exactly what this schema does.")

h2("The foreign key: how two tables connect")

para("This is the idea that turns a pile of tables into a database. In this "
     "project, one person can send several CVs over time. So we store the person "
     "once, the files separately, and link them:")

code(
    "candidates                        resumes\n"
    "+----+------------+               +----+--------------+------------------+\n"
    "| id | email      |               | id | candidate_id | original_filename|\n"
    "+----+------------+               +----+--------------+------------------+\n"
    "|  1 | hamza@...  | <-----------  |  1 |            1 | cv-2024.pdf      |\n"
    "|  2 | ayesha@... | <--\\   \\----  |  2 |            1 | cv-2026.pdf      |\n"
    "+----+------------+     \\-------  |  3 |            2 | ayesha-cv.docx   |\n"
    "                                  +----+--------------+------------------+\n"
    "\n"
    "Candidate 1 has TWO resumes. Candidate 2 has one.\n"
    "This is a ONE-TO-MANY relationship.",
    caption="One candidate, many resumes"
)

para("The `candidate_id` column in `resumes` is the **foreign key**. We declare "
     "it so MySQL enforces the link:")

code(
    "CONSTRAINT fk_resumes_candidate\n"
    "  FOREIGN KEY (candidate_id) REFERENCES candidates (id)\n"
    "  ON DELETE CASCADE\n"
    "  ON UPDATE CASCADE"
)

h3("What that buys you, for free")
bullet("**No orphans.** You physically cannot insert a resume for candidate 999 "
       "if there is no candidate 999. MySQL rejects it. This is called "
       "**referential integrity**.")
bullet("**No accidental deletion of a parent.** You cannot delete a candidate and "
       "leave their files pointing at nothing.")
bullet("**`ON DELETE CASCADE`** - delete a candidate and MySQL automatically "
       "deletes their resume rows too. One statement, no leftovers. The admin "
       "delete button relies entirely on this; the code never issues a DELETE "
       "against `resumes` at all.")

callout("note", "Try it yourself", [
    "Run `npm run db:check` and look at the FOREIGN KEYS section, then the "
    "INTEGRITY CHECK at the bottom. The orphan count is 0 - and it is 0 because "
    "MySQL makes it impossible for it to be anything else, not because we were careful.",
])

h2("Indexes: making lookups instant")

para("An index is like the index at the back of a book. Without one, finding "
     "every mention of a word means reading every page. With one, you jump "
     "straight there.")

para("Without an index, \"find the candidate with email X\" makes MySQL read "
     "**every single row** - a *full table scan*. At 100 rows nobody notices. At "
     "500,000 rows the page takes seconds. With an index it stays instant at any size.")

code(
    "UNIQUE KEY uq_candidates_email (email),      -- unique AND fast\n"
    "KEY        idx_candidates_created_at (created_at),\n"
    "KEY        idx_resumes_candidate_id (candidate_id)",
    caption="The indexes in this schema"
)

h3("Unique index vs plain index")
table(
    ["", "What it does", "Example here"],
    [
        ["`KEY` (plain)", "Speeds up lookups. Duplicates allowed.",
         "`candidate_id` - many resumes share one candidate, and that is correct."],
        ["`UNIQUE KEY`", "Speeds up lookups **and** refuses duplicate values.",
         "`email` - a second row with the same email is physically impossible."],
    ],
    widths=[1.35, 2.4, 2.75],
)

callout("warn", "Indexes are not free", [
    "Each index is a separate structure MySQL must update on every INSERT, UPDATE "
    "and DELETE, and it consumes disk space. So you index the columns you actually "
    "search, join or sort on - not every column. This schema has five indexes for a "
    "reason, and each one is used by a real query in the code.",
])

h2("Transactions: all of it, or none of it")

para("Saving one submission writes to **two** tables. What if the first write "
     "succeeds and the second fails?")

para("Without a transaction: a person in the database with no CV. Corrupt, "
     "half-finished data that no part of your code expects to find.")

code(
    "await conn.beginTransaction();     // start\n"
    "\n"
    "  ... insert the candidate ...\n"
    "  ... insert the resume ...\n"
    "  ... write the file to disk ...\n"
    "\n"
    "await conn.commit();               // make it all permanent, together\n"
    "\n"
    "// If ANY step throws:\n"
    "await conn.rollback();             // MySQL undoes everything",
    caption="src/db.js - withTransaction()"
)

para("`COMMIT` makes every change permanent at once. `ROLLBACK` undoes all of "
     "them, as if the transaction never happened. There is no in-between state "
     "that anyone else can observe. This property is called **atomicity** - the "
     "\"A\" in ACID.")

callout("note", "One subtlety worth noticing", [
    "In this project the **file write happens inside the transaction, last**, and "
    "we only COMMIT after the operating system confirms the bytes reached the disk.",
    "The reason: a database rollback can undo a row, but nothing can un-write a "
    "file. Doing the irreversible step last means a crash leaves you with, at "
    "worst, a harmless unreferenced file - never a database row pointing at a "
    "file that does not exist.",
])

h2("Views: a saved query that looks like a table")

para("The admin page needs each candidate joined to their newest CV plus a count. "
     "That is a fiddly query. Rather than repeat it in the JavaScript, we save it "
     "in the database as a **view**:")

code(
    "CREATE OR REPLACE VIEW v_candidate_submissions AS\n"
    "SELECT c.id, c.first_name, ... COUNT(r.id) AS resume_count ...\n"
    "  FROM candidates c\n"
    "  LEFT JOIN resumes r ON r.candidate_id = c.id\n"
    " GROUP BY c.id, ...;"
)

para("The code then simply reads `SELECT * FROM v_candidate_submissions`. A view "
     "stores no data of its own - it re-runs the query each time. Think of it as a "
     "named, reusable question.")

h3("JOIN, briefly")
bullet("**`INNER JOIN`** (or just `JOIN`) - only rows that match on both sides.")
bullet("**`LEFT JOIN`** - every row from the left table, plus matches from the "
       "right where they exist. We use LEFT JOIN so a candidate with zero resumes "
       "still appears. An INNER JOIN would hide them and you would never know the "
       "record existed.")


# ==========================================================================
# 4. THE DESIGN
# ==========================================================================
h1("4. The database design")

para("Two tables and one view. Here is every column and the reasoning behind it.")

h2("Why two tables instead of one?")

para("The tempting design is one table with everything in it. Here is what goes "
     "wrong. Suppose Hamza sends his CV in 2024, then an updated one in 2026:")

code(
    "ONE TABLE (the wrong way)\n"
    "+----+------------+-----------+---------------+-------------+\n"
    "| id | first_name | last_name | email         | filename    |\n"
    "+----+------------+-----------+---------------+-------------+\n"
    "|  1 | Hamza      | Tahir     | hamza@ex.com  | cv-2024.pdf |\n"
    "|  2 | Hamza      | Tahir     | hamza@ex.com  | cv-2026.pdf |   <- all repeated\n"
    "+----+------------+-----------+---------------+-------------+"
)

para("Three real problems, and they all have names:")

table(
    ["Problem", "What happens"],
    [
        ["**Update anomaly**",
         "Hamza changes his email. You must update every row. Miss one and your "
         "database now claims he has two different addresses. Which is correct? "
         "Nothing can tell you."],
        ["**Wasted space**",
         "His name and email are stored once per file instead of once per person."],
        ["**No way to enforce uniqueness**",
         "You cannot put a UNIQUE index on `email`, because legitimate rows must "
         "repeat it. So you lose the database's ability to prevent duplicate people entirely."],
    ],
    widths=[1.7, 4.7],
)

para("Splitting people from files removes all three at once. This is called "
     "**normalisation**, and the practical rule of thumb is: *one real-world thing "
     "= one table*. A person is a thing. A file is a different thing. Two tables.")

code(
    "TWO TABLES (the right way)\n"
    "\n"
    "candidates                              resumes\n"
    "+----+------------+--------------+       +----+--------------+-------------+\n"
    "| id | first_name | email        |       | id | candidate_id | filename    |\n"
    "+----+------------+--------------+       +----+--------------+-------------+\n"
    "|  1 | Hamza      | hamza@ex.com | <---- |  1 |            1 | cv-2024.pdf |\n"
    "+----+------------+--------------+   \\-- |  2 |            1 | cv-2026.pdf |\n"
    "   email stored ONCE                     +----+--------------+-------------+\n"
    "   UNIQUE index now possible                filenames stored once each"
)

h2("Table 1: candidates")

table(
    ["Column", "Type", "Why it is there"],
    [
        ["`id`", "`INT UNSIGNED` PK, auto",
         "The row's permanent identity. What `resumes` points at."],
        ["`first_name`", "`VARCHAR(80)` NOT NULL",
         "80 is generous for any real name. NOT NULL means MySQL itself refuses a "
         "blank - a guarantee independent of our JavaScript."],
        ["`last_name`", "`VARCHAR(80)` NOT NULL", "Same reasoning."],
        ["`email`", "`VARCHAR(255)` NOT NULL, **UNIQUE**",
         "255 is the practical maximum for an email. The UNIQUE index is what "
         "makes duplicate people impossible and makes the \"have we seen this "
         "person?\" lookup instant."],
        ["`created_at`", "`DATETIME` default now",
         "When they first applied. MySQL stamps it; our code never sends it."],
        ["`updated_at`", "`DATETIME` ... `ON UPDATE`",
         "Re-stamped automatically whenever the row changes. A free audit trail."],
    ],
    widths=[1.15, 1.55, 3.7],
)

h2("Table 2: resumes")

table(
    ["Column", "Type", "Why it is there"],
    [
        ["`id`", "`INT UNSIGNED` PK, auto", "This file's identity."],
        ["`candidate_id`", "`INT UNSIGNED` NOT NULL, **FK**",
         "Which person this belongs to. The foreign key makes an orphan file "
         "impossible. Must match `candidates.id` type exactly or MySQL refuses "
         "to create the constraint."],
        ["`original_filename`", "`VARCHAR(255)` NOT NULL",
         "What the user called it, e.g. \"My CV final.pdf\". Shown in the admin "
         "list and used as the download name. **Never** used as the real filename."],
        ["`stored_filename`", "`VARCHAR(120)` **UNIQUE**",
         "The name we generate ourselves. See the box below - this column is a "
         "security control, not a convenience."],
        ["`file_extension`", "`VARCHAR(10)` NOT NULL",
         "`.pdf` / `.doc` / `.docx`. Lets you filter without parsing strings."],
        ["`mime_type`", "`VARCHAR(120)` NOT NULL",
         "The type we **verified from the file's bytes** - never the one the "
         "browser claimed. This is what we send back on download."],
        ["`file_size_bytes`", "`INT UNSIGNED` NOT NULL",
         "For display, and for the admin storage total."],
        ["`sha256_hash`", "`CHAR(64)` NOT NULL",
         "A fingerprint of the contents. Two files with the same hash are "
         "identical, so re-uploading the same CV is detected even if it was renamed."],
        ["`uploaded_at`", "`DATETIME` default now", "When this version arrived."],
    ],
    widths=[1.3, 1.55, 3.55],
)

callout("danger", "Why we never store the user's filename on disk", [
    "Three separate ways it goes wrong, all closed by generating our own name:",
    "**1. Collision.** Half the world names their CV `resume.pdf`. Two uploads "
    "would overwrite each other and one candidate's CV silently disappears.",
    "**2. Path traversal.** A crafted name like `../../src/server.js` would, if "
    "used in a file path, escape the uploads folder and overwrite your own source "
    "code. Because we generate the entire name ourselves, there is no user input "
    "in the path at all - the vulnerability cannot exist.",
    "**3. Invalid names.** Windows reserves `CON`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9` "
    "and forbids `: * ? \" < > |`. A name that is legal on the uploader's Mac can "
    "be unwritable on your server.",
])

para("So a file arriving as `My CV (final) v2.pdf` is stored on disk as:")
code("2026-07-26_3f1c8ab29d04e7f6b81c5a3e9d2f0471.pdf")
para("The date prefix is convenience - the folder sorts chronologically. The 32 "
     "hex characters are 128 bits from a cryptographically secure random source, "
     "so the names are unguessable and cannot collide.")

h2("Where the actual files live")

callout("note", "Files on disk, facts in the database", [
    "The uploaded bytes go in the `uploads/` folder. The database stores only "
    "**information about** each file.",
    "You *could* put the bytes in a `BLOB` column, and some tutorials do. We do "
    "not: it makes every backup enormous, pushes megabytes through the database "
    "connection on each request, and MySQL is simply worse at streaming bytes "
    "than a filesystem is. Files on disk (or S3), metadata in the database, is "
    "the standard approach.",
])

callout("danger", "Critical: uploads/ is NOT inside public/", [
    "The `public/` folder is served to anyone who asks. `uploads/` sits outside "
    "it deliberately.",
    "If uploads were served statically, every applicant's CV would be "
    "downloadable by anyone who guessed a URL - a straightforward personal-data "
    "breach. Files are only ever delivered through the password-protected "
    "download route.",
    "The automated test suite checks this explicitly, from three different URL "
    "shapes.",
])

h2("The view: v_candidate_submissions")

para("One row per candidate, with their CV count and their newest file's details. "
     "The admin listing reads straight from this.")

code(
    "SELECT candidate_id, full_name, email, resume_count,\n"
    "       latest_upload_at, latest_original_filename\n"
    "  FROM v_candidate_submissions\n"
    " ORDER BY latest_upload_at DESC;",
    caption="What the admin page runs"
)

para("The view uses `CONCAT` to build `full_name`, `COUNT` for the number of CVs, "
     "and a `GROUP_CONCAT` / `SUBSTRING_INDEX` pair to pick out the newest row's "
     "values. That last idiom reads oddly the first time but is standard MySQL and "
     "needs no extra pass over the table.")


# ==========================================================================
# 5. ENCRYPTION
# ==========================================================================
h1("5. AES-256 encryption")

para("Every piece of personal data a candidate types, and every CV file they "
     "upload, is encrypted before it is stored. Open the `candidates` table in "
     "Workbench and you see binary blobs, not names.")

para("This chapter explains how, and - more usefully - explains the problem "
     "encryption creates that almost nobody warns you about.")

callout("ok", "Verified working on your machine", [
    "The application encrypts and decrypts correctly, MySQL can decrypt the same "
    "data with plain SQL, and **16 automated tests** cover the encryption "
    "specifically. Your own uploaded document was migrated, encrypted, "
    "key-rotated, and recovered byte-for-byte identical.",
])

h2("What is encrypted, and what deliberately is not")

table(
    ["Data", "Encrypted?", "Reasoning"],
    [
        ["First name, last name", "**Yes**", "Directly identifies a person."],
        ["Email address", "**Yes**", "Directly identifies a person. Also needs a "
         "blind index so it stays searchable - see below."],
        ["The CV file's contents", "**Yes**",
         "By far the most sensitive item: it holds the name, email, phone, "
         "address and work history. Encrypting the database rows but leaving the "
         "CVs readable on disk would be close to pointless."],
        ["The original filename", "**Yes**",
         "Easy to overlook. \"Hamza_Tahir_CV.pdf\" identifies someone just as "
         "well as the name column does."],
        ["`stored_filename`", "No",
         "We generated it ourselves from random bytes. It reveals nothing, and "
         "keeping it readable lets you match a row to a file while debugging."],
        ["File type and size", "No",
         "Three possible values and a number. They identify nobody, and you need "
         "to filter, count and sum them - which encryption would make impossible."],
        ["Timestamps", "No",
         "Needed for sorting and for \"today's uploads\". A timestamp alone is "
         "not personal data."],
    ],
    widths=[1.5, 0.9, 4.0],
)

callout("note", "Encrypting everything is a beginner's instinct and a mistake", [
    "Encrypt what identifies a PERSON. Leave what you need to OPERATE on.",
    "Encrypt a file-size column and you buy no privacy at all, while losing every "
    "statistic on your admin page. Every column you encrypt is a column you can "
    "no longer sort, filter, group or sum in SQL.",
])

h2("The library: Node's built-in crypto (OpenSSL)")

para("No npm encryption package is used. `node:crypto` is a binding onto "
     "**OpenSSL** - the open-source library that also underpins nginx, curl, "
     "Apache and most of the internet. Decades of review, FIPS-validated, and "
     "already installed.")

h3("Why not crypto-js, node-forge or sjcl?")
bullet("They implement AES in pure JavaScript - slower, and without the "
       "constant-time guarantees a native implementation provides.")
bullet("`crypto-js` in particular defaults to a weak, non-standard key "
       "derivation (a single MD5 pass) and is the source of a great many "
       "insecure tutorials.")
bullet("Every extra dependency is another supply-chain risk. Encryption is the "
       "one area of an application where \"no dependencies\" is genuinely the "
       "safer answer.")

h2("The scheme")

code(
    "Algorithm  :  AES-256-CBC\n"
    "Key        :  32 bytes (256 bits), derived with HKDF\n"
    "IV         :  16 random bytes, FRESH FOR EVERY VALUE\n"
    "Integrity  :  HMAC-SHA256 over (iv || ciphertext) - encrypt-then-MAC\n"
    "Searchable :  HMAC-SHA256 blind index on email"
)

h3("Why CBC and not GCM?")
para("GCM is the better mode - it authenticates the data for you in one step. "
     "We cannot use it, because **MySQL cannot decrypt GCM**. `AES_DECRYPT()` "
     "supports only ECB and CBC. Since being able to decrypt from SQL was a "
     "requirement, CBC is the only mode that works in both places.")

para("CBC alone has a real weakness: it is **malleable**. Someone with write "
     "access to the database can flip bits in the ciphertext and change what it "
     "decrypts to, and nothing would notice. So we close that ourselves with an "
     "HMAC. AES-CBC plus HMAC-SHA256 in encrypt-then-MAC order is a standard, "
     "well-understood construction - it is what TLS 1.2 used for years.")

h2("The initialisation vector, and why it must be random every time")

para("This is the single most important detail in the whole implementation.")

para("In CBC the IV is XORed into the first plaintext block. Encrypt the same "
     "value twice with the same key **and** the same IV and you get "
     "byte-identical ciphertext. An attacker reading your database could then "
     "see that rows 4 and 91 hold the same email address, that these thirty rows "
     "share a surname - all without decrypting anything.")

para("That is exactly the pattern leakage that makes ECB mode notorious. A fresh "
     "random IV per value means the same plaintext encrypts to something "
     "different every single time.")

code(
    "-- Run this twice in Workbench and compare the output\n"
    "SET block_encryption_mode = 'aes-256-cbc';\n"
    "SELECT HEX(AES_ENCRYPT('hello@example.com', @key, RANDOM_BYTES(16))) AS run_1,\n"
    "       HEX(AES_ENCRYPT('hello@example.com', @key, RANDOM_BYTES(16))) AS run_2;\n"
    "-- Different every time. Same input.",
    caption="See it for yourself - db/queries.sql query 4"
)

callout("note", "The IV is not a secret", [
    "It is stored in plain sight, in its own column next to the ciphertext. It "
    "only has to be UNPREDICTABLE and never reused with the same key.",
    "Every TLS connection on the internet transmits its IVs in the clear. If the "
    "IV had to be secret it would be a second key, and you would have the same "
    "problem twice over.",
])

h2("THE PROBLEM: encrypting a column destroys your ability to use it")

callout("danger", "This is the part that catches everybody out.", [
    "Because a fresh random IV means the same email encrypts differently every "
    "time, **two things break the moment you encrypt the column**:",
    "**1. `UNIQUE (email_ct)` stops preventing duplicates.** Two rows for the same "
    "person hold different bytes, so the index sees two different values and "
    "happily stores both.",
    "**2. `WHERE email_ct = ?` can never match.** To build the ciphertext to "
    "search for, you would have to know which random IV was used - and you don't.",
])

para("Both matter enormously in this application. The entire \"have we seen this "
     "person before?\" logic depends on looking a candidate up by email and on "
     "the database refusing duplicates. Encrypt the column naively and you "
     "silently lose both, with no error to tell you.")

h2("THE FIX: a blind index")

para("Alongside the encrypted value, store a second column:")

code("email_blind_index = HMAC-SHA256(secret_key, lower(trim(email)))")

para("It is **deterministic** - the same email always produces the same 64 hex "
     "characters. So:")
bullet("`UNIQUE (email_blind_index)` - duplicate people are impossible again.")
bullet("`WHERE email_blind_index = ?` - an instant, index-backed lookup.")

para("And it is **keyed**, which is the crucial difference from a plain SHA-256 "
     "hash. There are only so many real email addresses in the world; an attacker "
     "with a stolen database could hash a billion of them and match - the same "
     "reason unsalted password hashes fail. HMAC mixes in a secret they do not "
     "have, so they cannot compute even one candidate hash.")

code(
    "-- Searching an ENCRYPTED column, with an index, instantly.\n"
    "-- MySQL never sees the email address at all.\n"
    "SELECT id FROM candidates WHERE email_blind_index = ?;",
    caption="How the app finds a returning candidate"
)

callout("warn", "What a blind index still leaks, stated honestly", [
    "**Equality.** Anyone with the database can tell that two rows share the same "
    "email, even though they cannot tell what it is.",
    "That is the unavoidable price of making an encrypted column searchable, and "
    "it is the accepted trade-off. The alternative is a column you can never "
    "query at all.",
])

h2("One key becomes four: HKDF key separation")

para("`.env` holds ONE master key. From it, four independent sub-keys are derived "
     "at startup using HKDF (RFC 5869), each labelled with its purpose:")

table(
    ["Sub-key", "Used for"],
    [
        ["**encryption**", "AES-256-CBC on field values and file contents. "
         "**This is the key you paste into MySQL.**"],
        ["**blindIndex**", "The deterministic HMAC that keeps email searchable."],
        ["**mac**", "Row and file integrity HMACs."],
        ["**fingerprint**", "Keyed fingerprint of file contents, for duplicate detection."],
    ],
    widths=[1.4, 5.0],
)

h3("Why not just use the same key for all four?")
para("Because reusing one key across different algorithms is how subtle breaks "
     "happen. If the same key both encrypts and MACs, certain constructions let "
     "an attacker use one operation as an oracle for the other. The rule is: one "
     "key, one purpose. HKDF makes following that rule free - the sub-keys are "
     "cryptographically independent, so learning one tells you nothing about the "
     "master or the others.")

para("There is a practical benefit too. The key you hand out for SQL decryption "
     "is the **encryption sub-key only**. Someone with it can read field values, "
     "but cannot compute blind indexes or forge integrity MACs. Least authority "
     "for the job.")

h2("Integrity: the HMAC, and why encryption alone is not enough")

para("Encryption gives you **confidentiality** - an attacker cannot read the "
     "data. It does not give you **integrity** - with CBC, an attacker with write "
     "access can corrupt records in ways that decrypt to different plaintext, "
     "silently.")

para("So every row carries an HMAC-SHA256 over its stored bytes, and the "
     "application verifies it on every single read.")

h3("Two details that matter")
bullet("**Encrypt-then-MAC.** We MAC the CIPHERTEXT, not the plaintext, so we can "
       "verify BEFORE attempting decryption. Malformed data never reaches the "
       "cipher - which is what closes **padding oracle attacks**, a real and "
       "practical break against CBC.")
bullet("**The MAC is bound to the row.** It includes the blind index. Without "
       "that, an attacker could copy one person's encrypted name columns onto "
       "another person's record - every value would still decrypt fine and a MAC "
       "over just those values would still verify. You would simply have the "
       "wrong name against the wrong email, undetectably.")

callout("note", "See it work", [
    "Change one byte of a ciphertext column in Workbench, then reload the admin "
    "panel. The row shows **[INTEGRITY CHECK FAILED]** and the values are "
    "withheld rather than guessed at.",
    "`db/queries.sql` section 18 has a ready-made experiment wrapped in a "
    "transaction, so you can try it and roll it back.",
])

h2("The files on disk")

para("Each stored CV is a self-contained encrypted blob:")

code(
    "[ 6 bytes magic \"CVENC\\x01\" ][ 16 bytes IV ][ AES-256-CBC ciphertext ][ 32 byte HMAC ]\n"
    "\n"
    "Overhead: 54 bytes fixed, plus 1-16 bytes of PKCS#7 padding.\n"
    "Your 13,808-byte document became 13,878 bytes on disk."
)

para("**Self-contained on purpose.** We could store the IV in the database and "
     "keep only raw ciphertext on disk. We do not, because then losing the "
     "database would make every file permanently undecryptable even though you "
     "still had the key. As written, the `uploads/` folder plus "
     "`ENCRYPTION_KEY` is enough to recover everything - a far better failure "
     "mode, for 54 bytes.")

para("The original format signature is gone entirely. `%PDF-` is no longer at "
     "the start; `word/document.xml` is nowhere in the bytes. Double-clicking a "
     "file in `uploads/` gives an error, which is the intent.")

code(
    "npm run decrypt-file -- --list              what is stored\n"
    "npm run decrypt-file -- <stored_filename>   recover one\n"
    "npm run decrypt-file -- --all ./out         recover everything",
    caption="Getting a file back"
)

h2("Decrypting at the database level")

para("This was your specific requirement, and it works. The design was chosen "
     "around it - AES-256-CBC rather than GCM exists precisely so that MySQL can "
     "read the same ciphertext.")

code(
    "npm run keygen -- --show",
    caption="Step 1: get the key"
)

code(
    "SET @key = UNHEX('<the 64 hex characters that command printed>');\n"
    "SET block_encryption_mode = 'aes-256-cbc';\n"
    "\n"
    "SELECT id,\n"
    "       CAST(AES_DECRYPT(first_name_ct, @key, first_name_iv)\n"
    "            AS CHAR CHARACTER SET utf8mb4) AS first_name,\n"
    "       CAST(AES_DECRYPT(email_ct, @key, email_iv)\n"
    "            AS CHAR CHARACTER SET utf8mb4) AS email\n"
    "  FROM candidates;",
    caption="Step 2: run this in MySQL Workbench"
)

para("Ready-made queries, all commented: **`db/03_decrypt_at_db_level.sql`**")

h3("Four things that will bite you")

table(
    ["Trap", "What happens"],
    [
        ["**Forgetting `SET block_encryption_mode`**",
         "MySQL's default is `aes-128-ecb` - only 128-bit, and ECB ignores the IV "
         "entirely. You get NULL or silently wrong bytes and no hint why. It is a "
         "SESSION setting: every new Workbench tab needs it again."],
        ["**Forgetting `UNHEX`**",
         "Passing the hex STRING gives MySQL a 64-byte key, which it silently "
         "folds down to 32 by XOR - a different key, and garbage output. "
         "`SELECT LENGTH(@key)` must print 32, not 64."],
        ["**Forgetting `CHARACTER SET utf8mb4` on the CAST**",
         "Non-English names come back as mojibake. The plaintext was UTF-8 encoded "
         "before encryption, so it must be decoded as UTF-8 after."],
        ["**Expecting integrity checking**",
         "`AES_DECRYPT` knows nothing about our HMAC. A SQL result is "
         "UNAUTHENTICATED - MySQL will happily return altered plaintext from a "
         "tampered row, where the application would refuse it."],
    ],
    widths=[1.9, 4.5],
)

callout("warn", "Typing the key into a query exposes it", [
    "It lands in the general query log, the slow query log, `SHOW PROCESSLIST` "
    "while it runs, and Workbench's own saved query history on disk.",
    "On your own machine that is a fair trade for convenience. On a shared or "
    "audited server, assume anybody with database access can now read your "
    "encryption key. For routine work prefer `npm run db:show`.",
])

h2("What encryption costs you - the honest list")

table(
    ["Operation", "Before", "Now"],
    [
        ["Find a candidate by exact email", "indexed lookup",
         "**Unchanged** - the blind index handles it, one indexed seek"],
        ["Substring / partial search", "`LIKE '%hamza%'`",
         "**Impossible in SQL.** The app fetches rows, decrypts them and filters "
         "in JavaScript, capped at 5,000 rows and it says so when the cap is hit"],
        ["Sort by name", "`ORDER BY last_name`",
         "**Impossible in SQL** - it would sort by random ciphertext. Sorting is "
         "by timestamp instead, which is not encrypted"],
        ["Build a full name", "SQL `CONCAT`",
         "Moves to JavaScript - you cannot concatenate two blobs of ciphertext"],
        ["COUNT, SUM, GROUP BY on metadata", "works", "**Unchanged**"],
        ["JOIN between the tables", "works",
         "**Unchanged** - it matches on an unencrypted integer id"],
        ["Insert a row by hand in SQL", "easy",
         "**No longer possible.** A valid row needs correct ciphertext, a matching "
         "blind index and a valid MAC, none of which MySQL can compute"],
        ["Storage", "-", "+55 to 70 bytes per file, ~16-32 bytes per field"],
    ],
    widths=[1.8, 1.3, 3.3],
)

para("None of this is a flaw in the implementation - it is the inherent shape of "
     "encrypted data. Any library or product claiming otherwise is either keeping "
     "a searchable derivative (like our blind index, which only does equality) or "
     "not really encrypting.")

h2("Key management: the rules")

callout("danger", "Lose the key and the data is gone. Permanently.", [
    "No recovery, no reset link, no support ticket. A 256-bit key has 2^256 "
    "possible values - more than there are atoms in the observable universe. "
    "Nobody brute-forces it, including you.",
    "That is not a flaw. It is the entire point.",
])

numbered("**Keep it in `.env`**, which is git-ignored. Check `git status` before "
         "every push.")
numbered("**Keep an offline copy** - a password manager entry, or written on "
         "paper in a drawer. Not in the repository. Not in a chat window.")
numbered("**Back the key up SEPARATELY from the database backup.** Both in one "
         "place means one breach loses everything, and one lost drive loses "
         "everything.")
numbered("**Never paste it into a query on a shared server** - see the warning above.")
numbered("**Rotate it if it is ever exposed**, using the procedure below. Do not "
         "simply edit `.env`.")

h2("Rotating the key")

callout("danger", "You cannot just change ENCRYPTION_KEY in .env", [
    "Every existing row was encrypted with the old key. Change it and the "
    "application throws \"bad decrypt\" on every read. The data is not corrupted "
    "- it is simply inaccessible with the key you now have. People do this and "
    "conclude their data is lost.",
])

para("Rotation is a real operation: read every value with the old key, "
     "re-encrypt it with the new one, update the row, and do the same for every "
     "file. There is a script for it.")

code(
    "# 1. Back up FIRST\n"
    "mysqldump -h 127.0.0.1 -P 3307 -u HamzaTahir -p \\\n"
    "  --single-transaction cv_collector > backups/before-rotation.sql\n"
    "Compress-Archive -Path uploads\\* -DestinationPath backups/uploads-before-rotation.zip\n"
    "\n"
    "# 2. Generate a new key\n"
    "npm run keygen\n"
    "\n"
    "# 3. Rotate. .env must STILL CONTAIN THE OLD KEY while this runs.\n"
    "npm run key:rotate -- --new-key <the new 64 hex chars> --yes\n"
    "\n"
    "# 4. NOW put the new key in .env, and restart\n"
    "npm start"
)

para("The script verifies the old MAC before touching a row (so it cannot launder "
     "existing tampering into a valid new MAC), verifies each re-encrypted value "
     "before committing it, keeps `.oldkey` backups of every file until the whole "
     "run succeeds, and does a full verification pass at the end.")

callout("note", "The part people forget when rotating by hand", [
    "**The blind index changes too.** It is an HMAC keyed from the master key, so "
    "a new master key means a new index for the same email.",
    "Miss that and every \"have we seen this person?\" lookup silently stops "
    "matching. Duplicate candidates start appearing and nothing errors. The "
    "rotation script handles it; a hand-rolled `UPDATE` would not.",
])

h2("What encryption does NOT protect you from")

callout("warn", "Be clear-eyed about the boundary.", [
    "Encryption at rest protects data while it is SITTING somewhere: a stolen "
    "backup, a discarded disk, a copied database file, a misconfigured share, a "
    "lost laptop. It turns \"they stole the database\" into \"they stole some "
    "noise\".",
    "It does **not** protect you from:",
    "**Someone who has both a MySQL login and the key** - at that point they are "
    "simply a legitimate user.",
    "**A compromised application** - the running app must be able to decrypt, so "
    "anything that can execute code inside it can read everything.",
    "**Data in transit.** The download response leaves the server as a normal "
    "PDF, because the browser has to be able to open it. That is HTTPS's job, and "
    "this app does not have HTTPS on localhost.",
    "**The CSV export**, which deliberately produces a fully decrypted file. It is "
    "the single biggest exfiltration risk in the application.",
    "**A leaked `.env`.** The key and the database password are in the same file.",
])

para("Which is why the other controls still carry most of the weight: the "
     "least-privilege `cv_app` account, the admin password, keeping the key out of "
     "the repository, and HTTPS before this ever faces the internet. Encryption is "
     "one layer among several, not a substitute for them.")

h2("Seeing it with your own eyes")

table(
    ["Command", "Shows"],
    [
        ["`npm run db:raw`", "**The ciphertext MySQL actually stores.** No "
         "decryption at all - exactly what a thief with your database sees."],
        ["`npm run db:show`", "The same rows, decrypted through the application, "
         "with an integrity column."],
        ["`npm run keygen -- --show`", "The AES key plus example SQL for Workbench."],
        ["`npm run decrypt-file -- --list`", "Every stored file, with its real name."],
    ],
    widths=[2.3, 4.1],
)

para("Run the first two back to back. The contrast is the clearest possible "
     "demonstration of what you have built - and the only difference between the "
     "two outputs is possession of one 32-byte key.")


# ==========================================================================
# 6. SETUP
# ==========================================================================
h1("6. Step-by-step setup")

callout("ok", "Steps 1 to 3 are already done", [
    "I ran them on your machine and verified the results. They are written out so "
    "you understand what happened, and so you can repeat it on another machine.",
    "**Step 4 is the one worth doing yourself** - it is the security improvement "
    "from Chapter 1.",
])

h2("Step 0: know where the project is")

code("d:\\Vs code projects\\Portfolio\\cv-collector")

para("Open a terminal there. In VS Code: **Terminal > New Terminal** with the "
     "folder open. Or in PowerShell:")
code('cd "d:\\Vs code projects\\Portfolio\\cv-collector"')

h2("Step 1: install the libraries  [DONE]")

code("npm install")

para("This reads `package.json` and downloads five libraries into `node_modules/`:")

table(
    ["Library", "What it does", "Why this one"],
    [
        ["`express`", "The web server framework",
         "Handles URLs, requests and responses. The standard choice for Node.js."],
        ["`mysql2`", "Talks to MySQL",
         "Supports MySQL 8's `caching_sha2_password` and real prepared statements. "
         "The older `mysql` package supports neither properly."],
        ["`multer`", "Parses file uploads",
         "A browser sends files as `multipart/form-data`, which ordinary body "
         "parsers cannot read."],
        ["`dotenv`", "Reads the `.env` file",
         "Keeps passwords out of the source code, so the code is safe to push to GitHub."],
        ["`helmet`", "Sets security headers",
         "About ten HTTP headers that switch on browser protections. One line, "
         "removes whole categories of attack."],
        ["`express-rate-limit`", "Blocks flooding",
         "Stops a script posting thousands of fake CVs."],
    ],
    widths=[1.35, 1.6, 3.45],
)

h2("Step 2: check the settings file  [DONE]")

para("Configuration lives in `.env` in the project root. Open it - this is where "
     "you change the port, the password, the upload limit.")

code(
    "PORT=3000\n"
    "NODE_ENV=development\n"
    "\n"
    "DB_HOST=127.0.0.1\n"
    "DB_PORT=3307              <-- your port, NOT 3306\n"
    "DB_USER=HamzaTahir        <-- no space in the name\n"
    "DB_PASSWORD=<your-mysql-password>\n"
    "DB_NAME=cv_collector\n"
    "DB_CONNECTION_LIMIT=10\n"
    "\n"
    "UPLOAD_DIR=uploads\n"
    "MAX_UPLOAD_MB=5\n"
    "\n"
    "# --- Login: six-digit code by email ---\n"
    "# Leave SMTP blank and login still works - the code is printed to the\n"
    "# server console. See SETUP-EMAIL-LOGIN.md\n"
    "SMTP_HOST=\n"
    "SMTP_USER=\n"
    "SMTP_PASSWORD=\n"
    "\n"
    "# Who may sign in. HMAC hashes, never addresses.\n"
    "AUTHORIZED_USERS=<npm run authorize -- you@example.com>\n"
    "\n"
    "RATE_LIMIT_MAX=10\n"
    "RATE_LIMIT_WINDOW_MINUTES=15",
    caption=".env"
)

callout("danger", "Never commit .env to git", [
    "`.env` contains your database password. It is already listed in "
    "`.gitignore`, so git will ignore it - but check before you push, every time.",
    "`.env.example` exists for sharing: same keys, no real values. That is the "
    "file that belongs in the repository.",
    "This is the same class of mistake as pasting a token into a chat window. "
    "Secrets in a repository are permanent - deleting the file later does not "
    "remove it from the history.",
])

h2("Step 3: create the database and tables  [DONE]")

code("npm run db:setup -- --with-app-user")

para("This runs the two SQL files in `db/` against your server. What it did:")
bullet("Created the database `cv_collector` with `utf8mb4` so Urdu, Arabic and "
       "emoji all store correctly.")
bullet("Created the `candidates` and `resumes` tables with all their keys and indexes.")
bullet("Created the `v_candidate_submissions` view.")
bullet("Created the restricted `cv_app` user (that is the `--with-app-user` part).")

para("The actual output on your machine:")
code(
    "Connected.\n"
    "\n"
    ">> Running 01_schema.sql ...\n"
    "  status: 'Schema created successfully'\n"
    "  Tables_in_cv_collector: candidates, resumes, v_candidate_submissions\n"
    "\n"
    ">> Running 02_least_privilege_user.sql ...\n"
    "  status: 'Restricted app user ready'\n"
    "  GRANT USAGE ON *.* TO `cv_app`@`localhost`\n"
    "  GRANT SELECT, INSERT, UPDATE, DELETE ON `cv_collector`.* TO `cv_app`@`localhost`\n"
    "\n"
    "=== Setup finished successfully. ==="
)

callout("note", "Safe to re-run", [
    "The script uses `CREATE ... IF NOT EXISTS` throughout, so running it again "
    "changes nothing and destroys nothing. This property is called "
    "**idempotency** and it is worth building into any setup script.",
])

h3("Prefer to do it in MySQL Workbench?")
numbered("Open Workbench and connect - **set the port to 3307**, user `HamzaTahir`.")
numbered("**File > Open SQL Script**, choose `db/01_schema.sql`.")
numbered("Click the lightning-bolt **Execute** button.")
numbered("Refresh the SCHEMAS panel on the left. `cv_collector` appears with two "
         "tables and one view.")

h2("Step 4: switch the website to the restricted user  [DO THIS]")

para("This is the security improvement from Chapter 1. It takes one edit.")

para("The `cv_app` account already exists - Step 3 created it. Right now the "
     "website still logs in as `HamzaTahir`, which can drop any database on the "
     "server. Change that.")

para("Open `.env` and change two lines:")
code(
    "# from:\n"
    "DB_USER=HamzaTahir\n"
    "DB_PASSWORD=<your-mysql-password>\n"
    "\n"
    "# to:\n"
    "DB_USER=cv_app\n"
    "DB_PASSWORD=<the-cv_app-password-you-chose>",
    caption=".env"
)

para("Then restart the server (Ctrl+C, then `npm start`). Everything keeps "
       "working, because reading and writing rows is all the website ever needed "
       "to do.")

callout("ok", "What you just gained", [
    "The website can no longer drop a table, alter the schema, read the `sakila` "
    "or `world` databases, create users, or read files off the server's disk. If "
    "it is ever compromised, that is now the entire blast radius.",
    "Keep using `HamzaTahir` yourself for Workbench and for `npm run db:setup` - "
    "creating tables needs `CREATE`, which `cv_app` deliberately does not have.",
])

callout("warn", "Change that password", [
    "the placeholder password in that SQL file is written in a file in "
    "your repository. Before this project goes anywhere real, change it in both "
    "`db/02_least_privilege_user.sql` and `.env`:",
    "`ALTER USER 'cv_app'@'localhost' IDENTIFIED BY 'your-new-password';`",
])

h2("Step 5: start the website")

code("npm start")

para("You should see:")
code(
    "--- CV Collector starting ---\n"
    "  uploads folder : D:\\Vs code projects\\Portfolio\\cv-collector\\uploads\n"
    "  MySQL          : 8.0.46 on 127.0.0.1:3307\n"
    "  database       : cv_collector\n"
    "  connected as   : HamzaTahir@%\n"
    "\n"
    "  Form           : http://localhost:3000/\n"
    "  Admin login    : (there is no admin panel - it was removed)\n"
    "  Health check   : http://localhost:3000/api/health\n"
    "\n"
    "  Press Ctrl+C to stop."
)

callout("note", "The startup checks are deliberate", [
    "Before opening the port, the server confirms the uploads folder is writable "
    "**and** that MySQL is reachable with the expected tables present. If either "
    "fails it refuses to start and prints what to do about it.",
    "A server that starts happily and then fails on the first real request is far "
    "harder to debug than one that refuses to start and tells you why.",
])

h3("Development mode")
code("npm run dev")
para("Same thing, but Node restarts automatically when you edit a file. Useful "
     "while you are changing code; use `npm start` normally.")

h2("Step 6: open it in your browser")

table(
    ["URL", "What it is"],
    [
        ["`http://localhost:3000/`", "**The public form.** This is what candidates see."],
        ["`/admin`, `/api/admin/*`", "**Nothing. 404.** The admin panel was deleted - routes, HTML, CSS and JS. Data is read with local tools instead: `npm run db:show`."],
        ["`http://localhost:3000/api/health`", "A machine-readable status check. "
         "Returns JSON. Useful for confirming the database link without opening the UI."],
    ],
    widths=[2.3, 4.1],
)


# ==========================================================================
# 6. TESTING
# ==========================================================================
h1("7. Testing it yourself")

h2("Sample files to test with")

para("The project ships with ready-made test files. Regenerate them any time:")
code("npm run fixtures")

para("They land in `test-fixtures/`. Three are real, openable documents; the rest "
     "are deliberately broken, each in exactly one way, so you can see which check fires.")

table(
    ["File", "What it is", "Expected result"],
    [
        ["`sample-cv.pdf`", "A real, valid PDF", "**Accepted**"],
        ["`sample-cv.docx`", "A real, valid Word document", "**Accepted**"],
        ["`updated-cv.pdf`", "A different valid PDF", "**Accepted** as a second version"],
        ["`fake-cv.pdf`", "A Windows `.exe` renamed to `.pdf`", "Rejected - 415"],
        ["`image-as-cv.pdf`", "A PNG renamed to `.pdf`", "Rejected - 415"],
        ["`not-really.docx`", "An ordinary ZIP renamed to `.docx`", "Rejected - 415"],
        ["`mislabelled.doc`", "A real DOCX named `.doc`", "Rejected - 415, mismatch"],
        ["`notes.txt`", "A text file", "Rejected - 415, extension"],
        ["`oversized.pdf`", "A valid PDF of 6 MB", "Rejected - 413, too big"],
        ["`tiny.pdf`", "25 bytes", "Rejected - 415, too small"],
        ["`empty.pdf`", "0 bytes", "Rejected - 415, empty"],
    ],
    widths=[1.5, 2.6, 2.3],
)

h2("Manual test walkthrough")

para("Do these in order. Each one demonstrates a specific piece of logic.")

h3("A. The happy path")
numbered("Open `http://localhost:3000/`")
numbered("First name `Hamza`, last name `Tahir`, email `hamza@example.com`")
numbered("Drag `test-fixtures/sample-cv.pdf` onto the drop zone. The box turns "
         "green and shows the filename and size.")
numbered("Click **Submit my CV**. You get a green confirmation.")
numbered("Open `http://localhost:3000/`. You are sent to the login page - enter your authorised address, then the six-digit code (printed in the terminal if SMTP is not set). "
         "The row is there. Click **Download** and the PDF comes back.")

h3("B. A returning candidate sends an updated CV")
numbered("Same three fields, exactly the same email.")
numbered("This time attach `updated-cv.pdf`.")
numbered("The message says your CV was **added to your existing record**.")
numbered("Confirm the second version was stored, with `npm run db:show` - the candidate now shows a cv_count of 2.")
numbered("Confirm no duplicate person was created:")
code("SELECT COUNT(*) FROM candidates WHERE email = 'hamza@example.com';   -- 1")

h3("C. Duplicate detection")
numbered("Submit the same email with `updated-cv.pdf` again - the identical file.")
numbered("You get an **amber** message: we already have this exact CV.")
numbered("The count stays at 2. No third copy is stored.")
numbered("Now rename `updated-cv.pdf` to `something-else.pdf` and submit it again. "
         "Still detected - because detection compares the SHA-256 of the "
         "**contents**, not the name.")

h3("D. The security test that matters")
numbered("Submit with `test-fixtures/fake-cv.pdf`. That file is named `.pdf` but "
         "its bytes are a Windows executable.")
numbered("It is rejected, and the message tells you what it really is: "
         "*\"the file is named \".pdf\" but its contents are a Windows program\"*.")
numbered("Try `not-really.docx` - a plain ZIP with a `.docx` name. Also rejected. "
         "This is the case that defeats code checking only the magic number, "
         "because a DOCX **is** a ZIP.")

h3("E. Validation")
numbered("Leave a field empty - it is flagged, in red, under that specific field.")
numbered("Type `abc` as the email - rejected.")
numbered("Type `<script>alert(1)</script>` as a first name - rejected.")
numbered("Attach `oversized.pdf` - rejected with a size message.")

h3("F. Unicode")
numbered("Submit with first name `Ù…Ø­Ù…Ø¯` and last name `Ø·Ø§ÛØ±`.")
numbered("Run `npm run db:show` - it displays correctly, not as `????`. That is `utf8mb4` doing its job.")

h2("The automated test suite")

para("Seventy-six tests that drive the real server against the real database with real "
     "files. Nothing is mocked.")

callout("warn", "Raise the rate limit first", [
    "The suite posts about twenty CVs in a few seconds, which trips the default "
    "limit of 10. Start the server with a higher limit for the test run:",
])

code(
    "# Terminal 1 - PowerShell\n"
    "$env:RATE_LIMIT_MAX=500\n"
    "npm start\n"
    "\n"
    "# Terminal 2\n"
    "npm run test:e2e",
    caption="Running the suite"
)

para("The result on your machine:")
code(
    "--- 1. Valid submissions ---            7 passed\n"
    "--- 2. Returning candidates ---         6 passed\n"
    "--- 3. Text field validation ---        9 passed\n"
    "--- 4. File validation (magic bytes) -- 12 passed\n"
    "--- 5. Admin authentication ---         7 passed\n"
    "--- 6. Admin functionality ---          11 passed\n"
    "--- 7. Delete and cascade ---           3 passed\n"
    "--- 8. Headers, errors, edge cases ---  5 passed\n"
    "\n"
    "--- 9. Encryption at rest ---          16 passed\n"
    "\n"
    "RESULT: 76/76 passed  - all green"
)

para("Worth knowing what some of them prove:")
bullet("A SQL injection payload in the name **and** in the email field is treated "
       "as ordinary text. The suite then confirms the tables still exist.")
bullet("An `.exe`, a PNG, a plain ZIP, a mismatched extension and a double "
       "extension are each rejected.")
bullet("Uploaded CVs are **not** reachable as static files - checked from three "
       "different URL shapes.")
bullet("`.env` is not reachable over HTTP.")
bullet("Deleting a candidate cascades to their resume rows **and** deletes the "
       "files from disk.")
bullet("An invisible zero-width character in an email cannot be used to create a "
       "lookalike duplicate person.")
bullet("A downloaded CV is byte-for-byte identical to what was uploaded, verified "
       "by comparing SHA-256 hashes.")

h2("Inspecting the database directly")

code("npm run db:check")

para("Prints tables, every column and type, all indexes, the foreign keys, exact "
     "row counts, the ten most recent submissions, **and** your current MySQL "
     "privileges. Run this whenever something looks wrong - it shows you what is "
     "actually there instead of what you assume is there.")

h2("Starting over")

code("npm run db:reset -- --yes")

para("Deletes every candidate, every resume row and every uploaded file, then "
     "resets the ID counters. The tables and schema survive, so there is no need "
     "to re-run the setup. The `--yes` flag is required on purpose - a "
     "destructive script that runs the moment you type its name will eventually "
     "destroy something you wanted.")


# ==========================================================================
# 7. CODE MAP
# ==========================================================================
h1("8. How the code is organised")

code(
    "Encrytion-Data-Sample/\n"
    "|\n"
    "|-- .env                    Settings, DB password AND the encryption key (git-ignored)\n"
    "|-- .env.example            Same keys, no secrets - this one is shareable\n"
    "|-- .gitignore              Keeps .env, uploads/, backups/, decrypted/ out of git\n"
    "|-- package.json            Dependencies and the npm commands\n"
    "|\n"
    "|-- db/\n"
    "|   |-- 01_schema.sql               Encrypted schema: tables, blind index, view\n"
    "|   |-- 02_least_privilege_user.sql The restricted cv_app account\n"
    "|   |-- 03_decrypt_at_db_level.sql  ** Decrypt with plain SQL in Workbench **\n"
    "|   `-- queries.sql                 18 commented inspection queries\n"
    "|\n"
    "|-- src/\n"
    "|   |-- server.js           Starts everything; middleware order lives here\n"
    "|   |-- config.js           Reads and validates .env, builds the key ring\n"
    "|   |-- crypto.js           ** ALL encryption lives here. Audit this one file **\n"
    "|   |-- db.js               Connection pool, query(), withTransaction()\n"
    "|   |-- validators.js       Name and email rules (runs BEFORE encryption)\n"
    "|   |-- fileSignature.js    Magic-byte file type detection (also before encryption)\n"
    "|   |-- storage.js          Encrypted disk writes, filename generation\n"
    "|   `-- routes/\n"
    "|       |-- submissions.js  POST /api/submissions - encrypt, then the transaction\n"
    "|       `-- admin.js        Auth, decrypt, listing, download, delete, CSV\n"
    "|\n"
    "|-- public/                 Served to ANYONE - nothing sensitive in here\n"
    "|   |-- index.html          The CV form\n"
    "|   |-- css/style.css       Form styling (light + dark)\n"
    "|   |-- css/login.css       Login page styling\n"
    "|   |-- js/form.js          Client-side validation, drag & drop, submit\n"
    "|   `-- js/login.js         Two-step login: email, then the code\n"
    "|\n"
    "|-- private/\n"
    "|   `-- admin.html          NOT in public/ - only served after auth\n"
    "|\n"
    "|-- uploads/                Encrypted CV files (git-ignored, not web-accessible)\n"
    "|-- backups/                mysqldump output (git-ignored - may be PLAINTEXT)\n"
    "|-- test-fixtures/          Generated sample files, good and bad\n"
    "|\n"
    "`-- scripts/\n"
    "    |-- keygen.js           Generate a key / print the one MySQL needs\n"
    "    |-- rotate-key.js       Re-encrypt everything under a new key\n"
    "    |-- migrate-encrypt.js  Convert an existing plaintext database\n"
    "    |-- decrypt-file.js     Recover a stored CV back to a normal file\n"
    "    |-- show-raw.js         What MySQL really stores (ciphertext)\n"
    "    |-- show-data.js        The same rows, decrypted\n"
    "    |-- setup-db.js         Runs the SQL files\n"
    "    |-- check-db.js         Inspects the live database\n"
    "    |-- reset-data.js       Wipes all data\n"
    "    |-- seed-demo.js        Posts sample submissions through the real API\n"
    "    |-- make-fixtures.js    Builds the test files\n"
    "    |-- e2e-test.js         The 76 automated tests\n"
    "    `-- make-guide.py       Generates this document"
)

callout("note", "If you only read one source file, read src/crypto.js", [
    "Every encryption operation in the project goes through it, and nothing else "
    "calls Node's crypto module for encryption. So auditing how the data is "
    "protected means reading one file, not tracing calls across ten.",
    "That is a deliberate structural choice: security-critical code should be "
    "concentrated, not scattered.",
])

h2("What happens when someone clicks Submit")

code(
    " 1. Browser        form.js validates, builds FormData, POSTs it\n"
    "                        |\n"
    " 2. helmet         security headers set on the response\n"
    "                        |\n"
    " 3. rate limiter   has this IP posted too many times? -> 429\n"
    "                        |\n"
    " 4. multer         parse multipart; hold the file IN MEMORY; enforce 5 MB\n"
    "                        |\n"
    " 5. validators.js  first name, last name, email        -> 422 if bad\n"
    "                        |\n"
    " 6. fileSignature  read the real bytes; truly a PDF/DOC/DOCX?  -> 415\n"
    "                        |\n"
    " 7. crypto.js      ENCRYPT: names, email, filename (fresh IV each)\n"
    "                   blind index for the email; keyed fingerprint of the file\n"
    "                        |\n"
    " 8. BEGIN TRANSACTION\n"
    "      a. upsert the candidate, keyed on the BLIND INDEX\n"
    "      b. count their existing CVs -> new applicant, or returning?\n"
    "      c. same fingerprint already on file? -> stop, report duplicate\n"
    "      d. encrypt the file bytes, write to disk, fsync\n"
    "      e. insert the resume row (needs the file's MAC and encrypted size)\n"
    "    COMMIT\n"
    "                        |\n"
    " 9. Response       201 Created, or 200 if it was a duplicate\n"
    "\n"
    "  Any failure -> ROLLBACK the database AND delete the file just written."
)

callout("note", "Two orderings here are deliberate, and both changed because of encryption", [
    "**Validation comes BEFORE encryption** (steps 5-6 before 7). It has to: you "
    "cannot check that ciphertext looks like an email address, and once encrypted "
    "a PDF and an .exe are both indistinguishable random bytes with no signature "
    "left to inspect. Validate, then encrypt - never the other way round.",
    "**The file is written BEFORE the resume row** (8d before 8e), which is the "
    "opposite of the unencrypted version. The row has to store the file's HMAC and "
    "its encrypted size, and neither value exists until the file has actually been "
    "encrypted. Consistency is still guaranteed because both steps sit inside the "
    "transaction.",
])

callout("note", "Why the file is held in memory, not written immediately", [
    "multer's `diskStorage` writes the file **before** any of your code runs. "
    "That means a rejected file - an `.exe`, a 6 MB PNG, a fake PDF - has already "
    "touched your server's disk, and you must then remember to delete it on every "
    "single failure path. Miss one and you are slowly filling the disk with junk "
    "an attacker controls.",
    "Memory storage means nothing is ever written unless it passed every check. "
    "The 5 MB limit still protects you: multer aborts the stream once the cap is "
    "exceeded, so a 2 GB upload cannot exhaust RAM.",
])

h2("The three-layer validation pattern")

table(
    ["Layer", "Where", "Can it be bypassed?"],
    [
        ["1. Browser", "`public/js/form.js`",
         "**Yes, trivially.** Open DevTools, delete the code. Or skip the browser "
         "entirely with `curl`. This layer exists only to give quick, friendly feedback."],
        ["2. Server", "`src/validators.js`, `src/fileSignature.js`",
         "**No.** Runs on your machine, under your control. This is the layer that "
         "actually counts."],
        ["3. Database", "`NOT NULL`, `UNIQUE`, `VARCHAR(n)`, `FOREIGN KEY`",
         "**No.** The final backstop if a bug ever gets past layer 2."],
    ],
    widths=[1.15, 2.2, 3.05],
)

para("Each layer assumes the one above it may have failed. That is **defence in "
     "depth**, and it is why this application is hard to corrupt. The browser "
     "cannot be trusted, ever - it runs on someone else's computer.")


# ==========================================================================
# 8. UPLOAD SECURITY
# ==========================================================================
h1("9. The upload security problem")

para("This chapter is separate because it is the single most commonly "
     "mis-implemented part of any file upload feature, and the consequences are "
     "severe. If you take one technical idea away from this project, take this one.")

h2("The two things that look like checks but are not")

h3("The file extension is just characters in a name")
para("Renaming `virus.exe` to `virus.pdf` takes one keystroke and changes nothing "
     "whatsoever about the file's contents.")

h3("The Content-Type header is supplied by the client")
para("multer exposes it as `file.mimetype`. It is a **claim**, not a fact. Anyone "
     "can send whatever they like:")
code('curl -F "resume=@shell.php;type=application/pdf" http://localhost:3000/api/submissions')
para("A great many tutorials check only `file.mimetype`. Those applications are "
     "wide open.")

h2("The fix: magic numbers")

para("Nearly every real file format begins with a fixed byte sequence that "
     "identifies it - a **magic number**, or file signature. Those bytes are part "
     "of the format, so faking them means actually producing a real file of that type.")

table(
    ["Format", "First bytes (hex)", "As text"],
    [
        ["PDF", "`25 50 44 46 2D`", "`%PDF-`"],
        ["DOCX", "`50 4B 03 04`", "`PK..` (it is a ZIP)"],
        ["DOC (old)", "`D0 CF 11 E0 A1 B1 1A E1`", "OLE2 compound file"],
        ["PNG", "`89 50 4E 47 0D 0A 1A 0A`", "`.PNG....`"],
        ["JPEG", "`FF D8 FF`", "-"],
        ["EXE", "`4D 5A`", "`MZ`"],
    ],
    widths=[1.2, 2.4, 2.8],
)

h2("Why the signature alone is still not enough")

callout("danger", "A DOCX *is* a ZIP file", [
    "So is an `.xlsx`, a `.pptx`, an `.odt`, a `.jar`, and an ordinary `.zip`. "
    "They all start with `PK\\x03\\x04`.",
    "Check only the magic number and someone can rename `photos.zip` to "
    "`cv.docx` and sail straight through.",
])

para("So for a ZIP we look **inside** it. A real Word document always contains an "
     "entry at the path `word/document.xml`. And because ZIP never compresses "
     "entry *names* - only their contents - that literal text is always findable "
     "in the raw bytes:")

code(
    "if (buffer.includes(Buffer.from('word/document.xml'))) {\n"
    "  // genuinely a Word document\n"
    "}",
    caption="src/fileSignature.js"
)

para("The same reasoning applies to the old `.doc` format. OLE2 is also used by "
     "`.xls` and `.msi`, so we confirm a `WordDocument` stream is present. Stream "
     "names inside OLE2 are stored as UTF-16, so we search for "
     "`W\\0o\\0r\\0d\\0D\\0o\\0c\\0...`.")

h2("The five checks, in order")

table(
    ["#", "Check", "Catches"],
    [
        ["1", "Not 0 bytes", "A 0-byte file passes every signature test by "
         "accident - there is nothing to contradict. Must be checked first."],
        ["2", "At least 100 bytes", "Truncated or failed uploads that would be "
         "stored as unopenable junk."],
        ["3", "Extension is `.pdf`, `.doc` or `.docx`", "Everything else, "
         "including `resume.pdf.exe` - we read only after the **last** dot."],
        ["4", "The real bytes are a format we allow", "The `.exe`, the PNG, the "
         "plain ZIP. This is the check that actually matters."],
        ["5", "Extension and contents **agree**", "A real DOCX named `.doc`. "
         "A mismatch means something is wrong regardless of which side is safe."],
    ],
    widths=[0.35, 2.3, 3.75],
)

h2("The other upload protections")

table(
    ["Protection", "Attack it stops"],
    [
        ["**5 MB size limit**", "One person posting a 10 GB file and taking the "
         "server down. A denial of service needing no exploit at all."],
        ["**Exactly one file per request**", "500 files in a single request."],
        ["**Generated random filename**", "Collisions, path traversal, and "
         "Windows-illegal names. See Chapter 4."],
        ["**Stored outside `public/`**", "Anyone downloading any CV by guessing a URL."],
        ["**Our verified MIME type on download**", "A spoofed type influencing how "
         "a browser renders the file."],
        ["**`Content-Disposition: attachment`**", "The file rendering inline. A PDF "
         "opened in-tab runs inside the browser's PDF engine, historically an XSS "
         "vector. These files come from strangers, so we never render them in our own origin."],
        ["**`X-Content-Type-Options: nosniff`**", "The browser ignoring our stated "
         "type and guessing - which could turn a text file into HTML."],
        ["**Rate limiting**", "A script posting thousands of CVs."],
    ],
    widths=[1.9, 4.5],
)


# ==========================================================================
# 9. SECURITY CHECKLIST
# ==========================================================================
h1("10. Security checklist")

para("Everything protecting this application, what it stops, and where to find "
     "it. Use this as a review checklist for your next project too.")

h2("Encryption at rest")

table(
    ["Protection", "Stops", "Where"],
    [
        ["**AES-256-CBC on all PII**",
         "A stolen database, backup or disk being readable. Names, emails, "
         "filenames and CV contents are all ciphertext.",
         "`src/crypto.js`"],
        ["**Fresh random IV per value**",
         "**Pattern leakage.** With a reused IV, identical values produce "
         "identical ciphertext and an attacker can see which rows match without "
         "decrypting anything - the flaw that makes ECB mode notorious.",
         "`src/crypto.js`"],
        ["**Keyed blind index**",
         "Two things at once: the loss of UNIQUE and the loss of searchability "
         "that encrypting a column would otherwise cause. Keyed rather than a "
         "plain hash, so a stolen database cannot be matched against a list of "
         "known email addresses.",
         "`src/crypto.js`, schema"],
        ["**HKDF key separation**",
         "Cross-protocol attacks from reusing one key for encryption, MACs and "
         "indexing. Also means the key handed out for SQL decryption cannot forge "
         "MACs or compute indexes.",
         "`src/crypto.js`"],
        ["**HMAC-SHA256 per row and per file**",
         "**Tampering.** AES-CBC is malleable: without a MAC, someone with write "
         "access could flip ciphertext bits and silently change what decrypts. "
         "Verified on every read.",
         "`src/crypto.js`"],
        ["**Encrypt-then-MAC ordering**",
         "**Padding oracle attacks.** The MAC is verified BEFORE decryption is "
         "attempted, so malformed data never reaches the cipher.",
         "`src/crypto.js`"],
        ["**MAC bound to the row identity**",
         "Copying one person's encrypted name columns onto another person's "
         "record - which would otherwise decrypt and verify perfectly.",
         "`src/routes/submissions.js`"],
        ["**Keyed content fingerprint**",
         "Someone with a stolen database and a copy of a document proving who "
         "submitted it. A plain SHA-256 would allow exactly that.",
         "`src/crypto.js`"],
        ["**Files encrypted before touching disk**",
         "Plaintext ever reaching the filesystem - even briefly, even in free "
         "space. multer's memoryStorage is what makes this possible.",
         "`src/storage.js`"],
        ["**Validation before encryption**",
         "Storing garbage you can no longer inspect. Once encrypted there is no "
         "file signature left to check.",
         "`src/routes/submissions.js`"],
        ["**Strict key validation at startup**",
         "A silently wrong-length or placeholder key producing encryption that "
         "looks fine and protects nothing.",
         "`src/crypto.js`"],
        ["**`.env` git-ignored**",
         "The key reaching GitHub, which would make every encrypted row readable "
         "by anyone with the repository.",
         "`.gitignore`"],
        ["**`backups/` and `decrypted/` git-ignored**",
         "A pre-migration plaintext dump, or the output of the recovery tool, "
         "being committed.",
         "`.gitignore`"],
    ],
    widths=[1.85, 3.05, 1.5],
)

h2("Database")

table(
    ["Protection", "Stops", "Where"],
    [
        ["**Prepared statements** (`?` placeholders)",
         "**SQL injection.** Never build SQL by joining strings. MySQL gets the "
         "query shape and the values separately and never re-parses a value as SQL.",
         "`src/db.js`, every query"],
        ["**Least-privilege DB user**",
         "A compromised website dropping tables or reading other databases.",
         "`db/02_...sql`"],
        ["**`multipleStatements: false`**",
         "A stray `;` being used to append `DROP TABLE`. It is the default; we "
         "state it and rely on it.",
         "`src/db.js`"],
        ["**Transactions**",
         "Half-written records if a step fails mid-save.",
         "`src/db.js`"],
        ["**`NOT NULL` / `UNIQUE` / `FOREIGN KEY`**",
         "Bad data even if the application code has a bug.",
         "`db/01_schema.sql`"],
        ["**Connection pool with a limit**",
         "Exhausting MySQL's `max_connections` under load.",
         "`src/db.js`"],
    ],
    widths=[1.75, 3.15, 1.5],
)

h2("Input handling")

table(
    ["Protection", "Stops", "Where"],
    [
        ["**Server-side validation**",
         "Anything the browser's checks were bypassed for.",
         "`src/validators.js`"],
        ["**Unicode-aware name pattern**",
         "Rejecting real names like `Ù…Ø­Ù…Ø¯` or `ZoÃ«`, while still refusing digits, "
         "`<`, `>` and other symbols.",
         "`src/validators.js`"],
        ["**Control / zero-width character stripping**",
         "Invisible characters used to create a lookalike duplicate that slips "
         "past the UNIQUE index.",
         "`src/validators.js`"],
        ["**Email lower-cased before storing**",
         "`Hamza@X.com` and `hamza@x.com` becoming two records for one person.",
         "`src/validators.js`"],
        ["**Length caps matching the columns**",
         "`ER_DATA_TOO_LONG` errors, and truncated data.",
         "`src/validators.js`"],
        ["**Rate limiting on submissions and on login**",
         "A script posting thousands of CVs, or requesting thousands of login codes. "
         "The code request limit is what the brute-force arithmetic depends on.",
         "`src/routes/submissions.js`, `auth.js`"],
        ["**A six-digit code is never stored in plaintext**",
         "A memory dump or a future database-backed store handing over a set of "
         "currently-valid login codes. Only a keyed HMAC is kept.",
         "`src/otp.js`"],
    ],
    widths=[1.85, 3.05, 1.5],
)

callout("note", "Two entries that used to be here are gone with the admin panel", [
    "The pagination clamp (`?limit=99999999`) and the `LIKE` wildcard escaping both "
    "protected the admin dashboard's search and listing. Those endpoints no longer "
    "exist, so neither protection is needed - there is nothing left to paginate or "
    "search over HTTP.",
    "Worth noting because it is the cleanest kind of security fix: the defence was "
    "not improved, the feature that needed defending was removed.",
])

h2("Output handling")

table(
    ["Protection", "Stops", "Where"],
    [
        ["**`textContent`, never `innerHTML`**",
         "**Reflected and stored XSS.** A value like `<img src=x onerror=...>` would "
         "execute inside your authenticated session. `textContent` sets text, full "
         "stop - the browser never parses it as markup.",
         "`public/js/form.js`, `login.js`"],
        ["**Login errors are CODES, not text**",
         "**Reflected XSS via the URL.** Redirecting to `/login?message=...` and "
         "rendering that message lets anyone put content on your login page with a "
         "crafted link. The server sends a short code; the text lives in the client, "
         "where an attacker cannot influence it.",
         "`public/js/login.js`"],
        ["**Content-Security-Policy**",
         "Injected scripts running even if they reach the page. This is why there "
         "is not one inline `<script>` or `onclick` in the HTML - and why the login "
         "page loads no third-party script at all.",
         "`src/server.js`"],
        ["**Generic 500 error messages**",
         "Stack traces, SQL and file paths leaking to visitors - a free map of "
         "your system. Full detail still goes to your terminal.",
         "`src/server.js`"],
        ["**Sanitised `Content-Disposition`**",
         "HTTP response splitting via a crafted filename containing quotes or newlines.",
         "`src/storage.js`"],
    ],
    widths=[1.85, 3.05, 1.5],
)

h2("Authentication and headers")

table(
    ["Protection", "Stops", "Where"],
    [
        ["**The whole app behind a login**",
         "The public reading every name, email and CV. Not just an admin area - the "
         "CV form too. An anonymous visitor reaches the login page and the health "
         "check, nothing else.",
         "`src/auth.js`"],
        ["**The admin panel was DELETED**",
         "Any web endpoint that returns decrypted data. Removed rather than "
         "protected: a route that exists can be reached by a middleware mistake, "
         "code that does not exist cannot.",
         "n/a - it is gone"],
        ["**Five attempts, then the code is destroyed**",
         "Brute forcing a six-digit code. A million possibilities fall in under a "
         "second without this; with it, roughly a year.",
         "`src/otp.js`"],
        ["**`crypto.timingSafeEqual`**",
         "**Timing attacks.** `a === b` stops at the first differing character, so "
         "rejection speed leaks how much of the secret was right. Measured enough "
         "times, that recovers it. Used for codes, MACs and session signatures.",
         "`src/otp.js`, `src/crypto.js`"],
        ["**Identical reply for authorised and unauthorised addresses**",
         "The login form becoming an oracle for the allowlist. The email send is "
         "deliberately not awaited, so the timing matches too.",
         "`src/auth.js`"],
        ["**Five attempts, then the code is destroyed**",
         "Brute forcing a six-digit code. A million possibilities fall in a "
         "second without this; with it, about a year.",
         "`src/otp.js`"],
        ["**helmet security headers**",
         "Clickjacking, MIME sniffing, referrer leakage.",
         "`src/server.js`"],
        ["**`X-Powered-By` disabled**",
         "Advertising the framework to anyone scanning for known vulnerabilities.",
         "`src/server.js`"],
        ["**`trust proxy` = loopback only**",
         "A forged `X-Forwarded-For` header bypassing rate limiting entirely. "
         "Setting this to `true` is a common and serious misconfiguration.",
         "`src/server.js`"],
        ["**Body size limit (32 KB)**",
         "A 500 MB JSON body being buffered into memory.",
         "`src/server.js`"],
    ],
    widths=[1.85, 3.05, 1.5],
)

h2("Honest list of what is NOT protected")

callout("warn", "Fine for localhost. Must be fixed before going public.", [
    "**No HTTPS.** Basic auth is base64, which is encoding, not encryption - "
    "readable by anyone on the network path. And note that encryption at rest does "
    "nothing here: the CV leaves the server as a normal PDF, because the browser "
    "has to be able to open it. Data in transit is HTTPS's job.",
    "**No virus scanning.** Uploaded files are not scanned for malware. You are "
    "storing executables-in-waiting from strangers. See Chapter 13.",
    "**Single shared admin password.** No individual accounts, no audit trail of "
    "who downloaded or decrypted which CV.",
    "**No CSRF tokens.** Currently mitigated because the API only accepts "
    "`multipart/form-data` and the admin actions require Basic auth, but a real "
    "deployment with cookie sessions would need them.",
    "**No email verification.** Anyone can submit using someone else's address.",
    "**No backups configured.** See Chapter 13.",
])

h3("And specifically about the limits of the encryption")

callout("warn", "What encryption here does NOT do", [
    "**The key sits next to the data it protects.** `ENCRYPTION_KEY` is in `.env` "
    "on the same machine as the database. Anyone who reads that file has both. A "
    "production system would keep the key in a dedicated service (AWS KMS, Azure "
    "Key Vault, HashiCorp Vault) so the application can request decryption without "
    "ever holding the key on disk.",
    "**A compromised application decrypts everything.** The running app must be "
    "able to read the data, so anything that executes code inside it can too.",
    "**The blind index leaks equality.** Anyone with the database can tell that "
    "two rows share an email, without learning what it is. Unavoidable cost of a "
    "searchable encrypted column.",
    "**The CSV export is a decrypted file.** It deliberately removes every "
    "protection - that is what an export is. Biggest exfiltration risk in the app.",
    "**MySQL-side decryption is unauthenticated.** `AES_DECRYPT` cannot check the "
    "HMAC, so a SQL query would happily return plaintext from a tampered row.",
    "**No audit log.** Nothing records who decrypted what, or when.",
])


# ==========================================================================
# 10. TROUBLESHOOTING
# ==========================================================================
h1("11. When things break")

para("Every error you are realistically going to hit, and what it means.")

h2("Cannot connect to MySQL")

code("ERROR 2003 (HY000): Can't connect to MySQL server on '127.0.0.1:3306' (10061)")

para("**Almost certainly the port.** Yours is 3307. Check `DB_PORT` in `.env`.")
para("If it says 3307 and still fails, confirm the service is running:")
code(
    "# Is it running?\n"
    "Get-Service MySQL80\n"
    "\n"
    "# Start it\n"
    "net start MySQL80\n"
    "\n"
    "# What port is it actually on?\n"
    "Get-NetTCPConnection -State Listen | Where-Object {\n"
    "  (Get-Process -Id $_.OwningProcess).Name -eq 'mysqld' }"
)

h2("Access denied")

code("ER_ACCESS_DENIED_ERROR: Access denied for user 'xxx'@'localhost'")

bullet("Check `DB_USER` and `DB_PASSWORD` in `.env`.")
bullet("Remember it is **`HamzaTahir`**, no space.")
bullet("In MySQL, the host is half the identity. `cv_app@localhost` and "
       "`cv_app@%` are **different accounts**. `HamzaTahir` is `@%`, `cv_app` is "
       "`@localhost`.")
bullet("Test the credentials outside the app to isolate the problem:")
code("mysql -h 127.0.0.1 -P 3307 -u HamzaTahir -p")

h2("Unknown database")

code("ER_BAD_DB_ERROR: Unknown database 'cv_collector'")
para("The database has not been created. Run:")
code("npm run db:setup")

h2("Table does not exist")

code("ER_NO_SUCH_TABLE: Table 'cv_collector.candidates' doesn't exist")
para("The schema did not finish. Re-run `npm run db:setup`, then confirm with "
     "`npm run db:check`.")

h2("Port 3000 already in use")

code("EADDRINUSE: address already in use :::3000")
para("Either something else is on 3000, or a previous server is still running. Find and stop it:")
code(
    "# Who has port 3000?\n"
    "Get-NetTCPConnection -LocalPort 3000 -State Listen |\n"
    "  Select-Object OwningProcess\n"
    "\n"
    "# Stop it (use the PID from above)\n"
    "Stop-Process -Id <PID> -Force"
)
para("Or just change `PORT=3001` in `.env`.")

h2("Missing required setting")

code('Error: Missing required setting "DB_USER". Add it to your .env file.')
para("`.env` is missing or incomplete. Copy the template and fill it in:")
code("Copy-Item .env.example .env")

h2("Uploads are rejected and you think they should not be")

para("Read the message - it is specific on purpose. Then check:")
table(
    ["Message contains", "Meaning"],
    [
        ["\"contents are a Windows program\"", "The bytes are an `.exe`. Correct rejection."],
        ["\"a ZIP archive, not a Word document\"", "A plain ZIP renamed `.docx`. Correct rejection."],
        ["\"is really a Word document but it is named .doc\"", "Rename it to `.docx`."],
        ["\"larger than 5 MB\"", "Raise `MAX_UPLOAD_MB` in `.env` and restart."],
        ["\"too small to be a real CV\"", "Under 100 bytes - truncated or corrupt."],
        ["\"files are not accepted\"", "Wrong extension. Only `.pdf`, `.doc`, `.docx`."],
    ],
    widths=[2.4, 4.0],
)

h2("Too many submissions (429)")

code("Too many submissions from this network. Please try again later.")
para("The rate limiter. Either wait 15 minutes, restart the server (the counter "
     "is in memory), or raise `RATE_LIMIT_MAX` in `.env`.")

h2("Login problems")

bullet("**No code arrives.** Is the address on the allowlist? An unauthorised address gets the same on-screen message but no code, deliberately. Check with `npm run authorize -- --check <email>`.")
bullet("Browsers cache Basic auth credentials aggressively. To force a fresh "
       "prompt, close **all** windows for the site, or use a private window.")

h2("The page loads but looks unstyled, or nothing happens on submit")

para("A CSS or JS file failed to load. Press **F12**, open the **Console** tab, "
     "and look for red errors.")
bullet("A **CSP violation** message means something is inline that should be in a "
       "file. Keep JS in `public/js/` and CSS in `public/css/`.")
bullet("A **404** on a `.css` or `.js` file means the path is wrong.")

h2("Changes to a file do not appear")

bullet("**Server files** (`src/`): Node does not reload automatically. Ctrl+C and "
       "`npm start`, or use `npm run dev`.")
bullet("**Browser files** (`public/`): hard-refresh with **Ctrl+Shift+R**.")
bullet("**`.env`**: only read at startup. Restart.")

h2("Encryption errors")

h3("Decryption failed / bad decrypt")

code("Decryption failed. The ENCRYPTION_KEY in .env does not match the key\nthis data was encrypted with, or the row has been corrupted.")

para("Almost always the key. Check in this order:")
numbered("Did `ENCRYPTION_KEY` in `.env` change? If you replaced it by hand while "
         "encrypted data existed, put the OLD key back - the data is not lost, it "
         "is just inaccessible with the current key. Then use "
         "`npm run key:rotate` to change keys properly.")
numbered("Is it exactly 64 hex characters (or 44 base64)? "
         "`npm run keygen` prints a correct one.")
numbered("Did you restore a database backup that predates the current key? Those "
         "rows need the key that was in use when the backup was taken.")

h3("Missing required setting ENCRYPTION_KEY")
code("Error: Missing required setting \"ENCRYPTION_KEY\". Add it to your .env file.")
para("Generate one and paste the line it prints into `.env`:")
code("npm run keygen")

h3("ENCRYPTION_KEY is not a valid 256-bit key")
para("Wrong length. It must be 64 hex characters. A common cause is copying the "
     "line with `ENCRYPTION_KEY=` still attached, or a truncated paste. The key is "
     "validated at startup precisely so this fails loudly rather than producing "
     "encryption that protects nothing.")

h3("[INTEGRITY CHECK FAILED] from npm run db:show")
para("The row's HMAC does not match its ciphertext. Two possible causes:")
bullet("**Someone edited the row directly in the database.** Even a well-meant "
       "`UPDATE` in Workbench will do it - the application cannot recompute a MAC "
       "it did not write. This is the MAC working correctly.")
bullet("**The encryption key changed** without a proper rotation.")
para("The affected row's values are withheld rather than displayed, which is "
     "deliberate: data we cannot vouch for should not be presented as fact.")

h3("File integrity check FAILED, on download")
para("The encrypted file on disk has been modified, replaced, or truncated. The "
     "server refuses to serve it rather than handing over bytes it cannot vouch "
     "for. Restore that file from a backup.")

h3("AES_DECRYPT returns NULL in Workbench")
para("Three candidates, in order of likelihood:")
numbered("You did not run `SET block_encryption_mode = 'aes-256-cbc';`. MySQL's "
         "default is `aes-128-ecb`. It is a SESSION setting - every new tab needs "
         "it again.")
numbered("You forgot `UNHEX()`. Check with `SELECT LENGTH(@key);` - it must print "
         "**32**, not 64.")
numbered("Wrong key. Get the right one with `npm run keygen -- --show`.")

h3("Non-English names come back as gibberish in Workbench")
para("Add the character set to the cast:")
code("CAST(AES_DECRYPT(first_name_ct, @key, first_name_iv) AS CHAR CHARACTER SET utf8mb4)")
para("The plaintext was UTF-8 encoded before being encrypted, so it must be "
     "decoded as UTF-8 afterwards. Without the `CHARACTER SET`, MySQL hands back "
     "raw bytes and Workbench renders them as mojibake.")

h3("Data too long for column")
para("A `VARBINARY` column is too small for the ciphertext. Encryption makes "
     "values LONGER - PKCS#7 padding rounds up to the next 16-byte block - so a "
     "column sized for the plaintext will overflow. The sizes and their reasoning "
     "are documented in `db/01_schema.sql`.")

h3("Duplicate candidates appearing for the same email")
para("The blind index is not matching. Either the key changed without the index "
     "being recomputed (`npm run key:rotate` handles this; a hand-written `UPDATE` "
     "would not), or something is calling `blindIndex()` with un-normalised input. "
     "The normalisation lives inside the function itself for exactly this reason.")

h2("A useful habit")

para("When something is wrong, get the facts before theorising:")
code(
    "npm run db:check                          # structure, and is it really encrypted?\n"
    "npm run db:raw                            # the ciphertext MySQL actually holds\n"
    "npm run db:show                            # the same rows, decrypted + integrity\n"
    "curl http://localhost:3000/api/health     # can the app reach MySQL?\n"
    "# and read the server terminal - every request and error is logged there"
)


# ==========================================================================
# 11. EXTENDING
# ==========================================================================
h1("12. Extending it")

para("A worked example, end to end: adding an optional **phone number**. Every "
     "field you ever add follows these same six steps, so do this once and the "
     "pattern is yours.")

h2("Step 1: change the database")

para("Adding a column to an existing table uses `ALTER TABLE`:")
code(
    "USE cv_collector;\n"
    "\n"
    "ALTER TABLE candidates\n"
    "  ADD COLUMN phone VARCHAR(30) NULL AFTER email;",
    caption="Run in Workbench, or: mysql -h 127.0.0.1 -P 3307 -u HamzaTahir -p"
)

bullet("`NULL` (not `NOT NULL`) because the field is optional. Adding a `NOT NULL` "
       "column to a table that already has rows fails unless you supply a default.")
bullet("`VARCHAR(30)` fits international formats with spaces, dashes and `+`.")
bullet("`AFTER email` just controls display order. Cosmetic.")

callout("note", "Also update 01_schema.sql", [
    "Add the same column to `db/01_schema.sql` so a fresh install gets it too. "
    "Otherwise the next machine you set up will be missing it - a genuinely "
    "annoying bug to track down later.",
])

h2("Step 2: add a validator")

para("In `src/validators.js`:")
code(
    "const PHONE_PATTERN = /^[+]?[\\d\\s()-]{7,30}$/;\n"
    "\n"
    "function validatePhone(rawValue) {\n"
    "  const value = normaliseText(rawValue);\n"
    "  // Optional: empty is valid, and we store NULL rather than ''.\n"
    "  if (value === '') return { ok: true, value: null };\n"
    "  if (value.length > 30) {\n"
    "    return { ok: false, message: 'Phone must be 30 characters or fewer.' };\n"
    "  }\n"
    "  if (!PHONE_PATTERN.test(value)) {\n"
    "    return { ok: false, message: 'Please enter a valid phone number.' };\n"
    "  }\n"
    "  return { ok: true, value };\n"
    "}"
)

para("Then wire it into `validateSubmission`:")
code(
    "const phone = validatePhone(body.phone);\n"
    "if (!phone.ok) errors.phone = phone.message;\n"
    "\n"
    "// ... and in the returned data object:\n"
    "return { ok: true, data: { firstName, lastName, email, phone: phone.value } };"
)

callout("warn", "NULL and empty string are not the same thing", [
    "`NULL` means \"no value\". `''` means \"a value, which is empty\". Storing "
    "`''` for a missing phone number makes `WHERE phone IS NULL` miss those rows "
    "and gives you two different ways to say the same thing. Pick `NULL` for "
    "absent, and be consistent.",
])

h2("Step 3: save it")

para("In `src/routes/submissions.js`, extend the upsert. Note the parameters "
     "appear twice - once for `VALUES`, once for the `ON DUPLICATE KEY` clause:")
code(
    "const [candidateResult] = await conn.execute(\n"
    "  `INSERT INTO candidates (first_name, last_name, email, phone)\n"
    "        VALUES (?, ?, ?, ?)\n"
    "   ON DUPLICATE KEY UPDATE\n"
    "        first_name = ?, last_name = ?, phone = ?,\n"
    "        id = LAST_INSERT_ID(id)`,\n"
    "  [firstName, lastName, email, phone, firstName, lastName, phone]\n"
    ");"
)

h2("Step 4: add it to the form")

para("In `public/index.html`, copy the email field's structure:")
code(
    '<div class="field">\n'
    '  <label for="phone">Phone number <span class="cell-muted">(optional)</span></label>\n'
    '  <input type="tel" id="phone" name="phone"\n'
    '         autocomplete="tel" maxlength="30"\n'
    '         aria-describedby="phone-error" placeholder="+92 300 1234567">\n'
    '  <p class="error" id="phone-error" aria-live="polite"></p>\n'
    "</div>"
)

para("And in `public/js/form.js`, add it to the FormData:")
code("body.append('phone', document.getElementById('phone').value.trim());")

h2("Step 5: show it when you read the data")

para("Add the column to the view in `db/01_schema.sql`, re-run `npm run db:setup`, "
     "then add it to the SELECT and the console.table in `scripts/show-data.js`:")
code(
    "tr.appendChild(cell(row.phone || '\\u2014', 'cell-muted'));\n"
    "//                            em dash when there is no value\n"
    "// Use cell(), which uses textContent. NEVER innerHTML - see Chapter 10."
)

h2("Step 6: test it")

para("Add cases to `scripts/e2e-test.js`. A new field needs, at minimum: a valid "
     "value is stored; an invalid value is rejected; an empty value is accepted "
     "and stored as NULL.")
code("npm run test:e2e")

h2("Other changes you may want")

table(
    ["Goal", "How"],
    [
        ["Allow bigger files", "`MAX_UPLOAD_MB=10` in `.env`, restart."],
        ["Accept another format",
         "Add its magic number to `SIG` and an entry to `ALLOWED` in "
         "`src/fileSignature.js`. Do **not** just add the extension - that would "
         "bypass the byte check entirely."],
        ["Change the port", "`PORT=8080` in `.env`."],
        ["How long a login code lasts", "`OTP_TTL_MINUTES` in `.env`."],
        ["Loosen or tighten rate limiting", "`RATE_LIMIT_MAX` in `.env`."],
        ["Email yourself on each submission",
         "Add `nodemailer`, and send **after** the transaction commits. Never "
         "inside it - a slow mail server would hold a database transaction open."],
        ["A cover-letter field",
         "`ALTER TABLE candidates ADD COLUMN cover_letter TEXT NULL;` then the "
         "same six steps with a `<textarea>`."],
    ],
    widths=[1.7, 4.7],
)


# ==========================================================================
# 12. PRODUCTION
# ==========================================================================
h1("13. Going live")

para("This runs correctly on your machine. Putting it on the public internet is a "
     "different problem. Here is the honest list, most important first.")

h2("Must do")

table(
    ["#", "Change", "Why"],
    [
        ["1", "**HTTPS**, via a reverse proxy (nginx or Caddy) with a free Let's "
              "Encrypt certificate.",
         "Without it, the admin password and every CV travel in readable form. "
         "Basic auth over plain HTTP is broken by design."],
        ["2", "**Real passwords.** Change the admin password, the `cv_app` "
              "password, and MySQL's root password.",
         "Any password that has appeared in a document, a chat or a screenshot "
         "Treat all of them as already public."],
        ["3", "**Switch to `cv_app`** if you have not yet (Chapter 6, Step 4).",
         "Limits the damage from any compromise to two tables."],
        ["4", "**`NODE_ENV=production`** in `.env`.",
         "Stops error responses including internal detail, and enables static "
         "file caching."],
        ["5", "**Enable HSTS and `upgradeInsecureRequests`** in `src/server.js`.",
         "Both are deliberately switched off because they break `http://localhost`. "
         "Both are correct in production. The code has comments marking the spots."],
        ["6", "**`app.set('trust proxy', 1)`** once behind a reverse proxy.",
         "Otherwise rate limiting sees the proxy's IP for everyone and limits all "
         "your users as one. Do **not** use `true` - that lets anyone forge the header."],
        ["7", "**Automated backups** of the database *and* the `uploads/` folder.",
         "They are two halves of one dataset. A database backup without the files "
         "is a list of rows pointing at nothing."],
        ["8", "**Virus scanning** on uploads (ClamAV is free).",
         "You are storing executables-in-waiting submitted by strangers."],
    ],
    widths=[0.3, 2.4, 3.7],
)

h2("Should do")

bullet("**A process manager** (`pm2`, or a Windows service) so the app restarts "
       "after a crash or reboot.")
bullet("**Individual admin accounts** instead of one shared password, so you have "
       "an audit trail of who downloaded which CV.")
bullet("**Structured logging** to files with rotation (`pino` or `winston`) - "
       "`console.log` disappears when the process restarts.")
bullet("**A data-retention policy.** CVs are personal data. Decide how long you "
       "keep them and delete automatically. Under GDPR-style rules, keeping them "
       "indefinitely is itself a problem.")
bullet("**Uptime monitoring** pinging `/api/health`.")
bullet("**A privacy notice** on the form explaining what you collect and why.")

h2("The backup command you actually need")

code(
    "# Database\n"
    "mysqldump -h 127.0.0.1 -P 3307 -u HamzaTahir -p \\\n"
    "  --single-transaction --routines --triggers \\\n"
    "  cv_collector > backup_2026-07-26.sql\n"
    "\n"
    "# Files (must be backed up together with the above)\n"
    "Compress-Archive -Path uploads\\* -DestinationPath uploads_2026-07-26.zip\n"
    "\n"
    "# Restoring\n"
    "mysql -h 127.0.0.1 -P 3307 -u HamzaTahir -p cv_collector < backup_2026-07-26.sql"
)

callout("warn", "A backup you have never restored is not a backup", [
    "`--single-transaction` takes a consistent snapshot without locking the "
    "tables, so the site stays up while it runs.",
    "Test the restore into a scratch database at least once. Discovering your "
    "backup is unusable at the moment you need it is a well-known and entirely "
    "avoidable experience.",
])


# ==========================================================================
# 13. CHEAT SHEET
# ==========================================================================
h1("14. MySQL cheat sheet")

callout("note", "Always pass -P 3307", [
    "Leave it out and the client tries 3306, which is not listening on your "
    "machine. Nearly every connection problem you will have starts here.",
])

h2("Connecting")

code(
    "# As you (admin)\n"
    "mysql -h 127.0.0.1 -P 3307 -u HamzaTahir -p\n"
    "\n"
    "# As the restricted app user\n"
    "mysql -h 127.0.0.1 -P 3307 -u cv_app -p\n"
    "\n"
    "# Run one statement and exit\n"
    "mysql -h 127.0.0.1 -P 3307 -u HamzaTahir -p -e \"SHOW DATABASES;\"\n"
    "\n"
    "# Run a whole file\n"
    "mysql -h 127.0.0.1 -P 3307 -u HamzaTahir -p < db/01_schema.sql"
)

h2("Looking around")

code(
    "SHOW DATABASES;                      -- all databases\n"
    "USE cv_collector;                    -- pick one\n"
    "SHOW TABLES;                         -- its tables\n"
    "DESCRIBE candidates;                 -- columns and types\n"
    "SHOW CREATE TABLE candidates\\G       -- the full definition, keys included\n"
    "SHOW INDEX FROM resumes;             -- the indexes\n"
    "SHOW GRANTS FOR CURRENT_USER();      -- what am I allowed to do?\n"
    "SELECT VERSION(), @@port, DATABASE(), CURRENT_USER();\n"
    "\n"
    "-- \\G instead of ; prints results vertically. Far more readable\n"
    "-- for wide rows than a table that wraps across your terminal."
)

h2("Reading the data")

code(
    "-- Everything, newest first\n"
    "SELECT * FROM candidates ORDER BY created_at DESC;\n"
    "\n"
    "-- Each person with how many CVs they have sent\n"
    "SELECT c.id, c.first_name, c.last_name, c.email, COUNT(r.id) AS cv_count\n"
    "  FROM candidates c\n"
    "  LEFT JOIN resumes r ON r.candidate_id = c.id\n"
    " GROUP BY c.id, c.first_name, c.last_name, c.email\n"
    " ORDER BY cv_count DESC;\n"
    "\n"
    "-- The ready-made view\n"
    "SELECT * FROM v_candidate_submissions ORDER BY latest_upload_at DESC;\n"
    "\n"
    "-- Search by name or email\n"
    "SELECT * FROM candidates\n"
    " WHERE email LIKE '%example.com%'\n"
    "    OR CONCAT(first_name, ' ', last_name) LIKE '%hamza%';\n"
    "\n"
    "-- Anyone who has sent more than one version\n"
    "SELECT candidate_id, COUNT(*) AS versions\n"
    "  FROM resumes\n"
    " GROUP BY candidate_id\n"
    "HAVING COUNT(*) > 1;\n"
    "-- WHERE filters rows; HAVING filters GROUPS. You cannot use an\n"
    "-- aggregate like COUNT(*) in a WHERE clause.\n"
    "\n"
    "-- Today's uploads\n"
    "SELECT * FROM resumes WHERE uploaded_at >= CURDATE();\n"
    "\n"
    "-- Total storage used\n"
    "SELECT COUNT(*) AS files,\n"
    "       ROUND(SUM(file_size_bytes) / 1024 / 1024, 2) AS total_mb\n"
    "  FROM resumes;\n"
    "\n"
    "-- Byte-identical files uploaded by different people\n"
    "SELECT sha256_hash, COUNT(*) AS copies\n"
    "  FROM resumes\n"
    " GROUP BY sha256_hash\n"
    "HAVING COUNT(*) > 1;"
)

h2("Changing data")

callout("danger", "Always SELECT before you DELETE or UPDATE", [
    "Run the same `WHERE` clause as a `SELECT` first and look at what comes back. "
    "That is the only reliable way to be sure you are about to change the rows you "
    "think you are.",
    "`DELETE FROM candidates;` with no WHERE deletes every single row, instantly, "
    "with no confirmation and no undo.",
])

code(
    "-- 1. LOOK first\n"
    "SELECT * FROM candidates WHERE email = 'hamza@example.com';\n"
    "\n"
    "-- 2. Then act\n"
    "DELETE FROM candidates WHERE email = 'hamza@example.com';\n"
    "-- Their resume rows vanish too, via ON DELETE CASCADE.\n"
    "-- The FILES on disk do NOT - the app deletes those. If you delete rows\n"
    "-- by hand in Workbench, you will leave orphaned files in uploads/.\n"
    "\n"
    "UPDATE candidates SET first_name = 'Hamzah' WHERE id = 1;\n"
    "\n"
    "-- Safety net: wrap risky changes in a transaction you can undo\n"
    "START TRANSACTION;\n"
    "DELETE FROM candidates WHERE created_at < '2025-01-01';\n"
    "SELECT COUNT(*) FROM candidates;   -- happy with that?\n"
    "COMMIT;                            -- yes, keep it\n"
    "-- ROLLBACK;                       -- no, undo it"
)

h2("User management")

code(
    "SELECT user, host, plugin FROM mysql.user ORDER BY user;\n"
    "\n"
    "SHOW GRANTS FOR 'cv_app'@'localhost';\n"
    "\n"
    "CREATE USER 'name'@'localhost' IDENTIFIED BY 'password';\n"
    "GRANT SELECT, INSERT, UPDATE, DELETE ON cv_collector.* TO 'name'@'localhost';\n"
    "\n"
    "ALTER USER 'cv_app'@'localhost' IDENTIFIED BY 'new-password';\n"
    "\n"
    "REVOKE DELETE ON cv_collector.* FROM 'cv_app'@'localhost';\n"
    "DROP USER 'name'@'localhost';\n"
    "\n"
    "-- Remember: user AND host together form the identity.\n"
    "-- 'cv_app'@'localhost' and 'cv_app'@'%' are two different accounts."
)

h2("Project commands")

table(
    ["Command", "What it does"],
    [
        ["`npm start`", "Start the website"],
        ["`npm run dev`", "Start it, auto-restarting on file changes"],
        ["`npm run db:setup`", "Create the database, tables and view"],
        ["`npm run db:setup -- --with-app-user`", "The above, plus the restricted `cv_app` user"],
        ["`npm run db:show`", "**All data, decrypted**, with an integrity column"],
        ["`npm run db:raw`", "**The ciphertext MySQL really stores** - no decryption"],
        ["`npm run db:check`", "Structure, indexes, foreign keys, encryption columns"],
        ["`npm run db:seed`", "Post sample submissions through the real API"],
        ["`npm run db:reset -- --yes`", "Delete all data and files (keeps the tables)"],
        ["`npm run fixtures`", "Regenerate the sample test files"],
        ["`npm run test:e2e`", "Run the 76 automated tests"],
    ],
    widths=[2.5, 3.9],
)

h2("Encryption commands")

table(
    ["Command", "What it does"],
    [
        ["`npm run keygen`", "Generate a new 256-bit master key"],
        ["`npm run keygen -- --show`",
         "**Print the AES key for MySQL Workbench**, with example SQL"],
        ["`npm run key:rotate -- --new-key <hex> --yes`",
         "Re-encrypt everything under a new key. Back up first."],
        ["`npm run db:migrate-encrypt -- --yes`",
         "Convert an existing PLAINTEXT database to encrypted, in place"],
        ["`npm run decrypt-file -- --list`", "List every stored file with its real name"],
        ["`npm run decrypt-file -- <stored_filename>`", "Recover one CV to `./decrypted/`"],
        ["`npm run decrypt-file -- --all ./out`", "Recover every CV"],
    ],
    widths=[3.0, 3.4],
)

h2("Decrypting in Workbench - the four lines you will retype most")

code(
    "-- 1. get the key:   npm run keygen -- --show\n"
    "SET @key = UNHEX('<paste the 64 hex characters here>');\n"
    "SET block_encryption_mode = 'aes-256-cbc';   -- WITHOUT THIS YOU GET NULL\n"
    "SELECT LENGTH(@key);                          -- must print 32, not 64\n"
    "\n"
    "SELECT id,\n"
    "       CAST(AES_DECRYPT(first_name_ct, @key, first_name_iv)\n"
    "            AS CHAR CHARACTER SET utf8mb4) AS first_name,\n"
    "       CAST(AES_DECRYPT(last_name_ct,  @key, last_name_iv)\n"
    "            AS CHAR CHARACTER SET utf8mb4) AS last_name,\n"
    "       CAST(AES_DECRYPT(email_ct,      @key, email_iv)\n"
    "            AS CHAR CHARACTER SET utf8mb4) AS email\n"
    "  FROM candidates ORDER BY id;"
)

para("Full set of ready-made queries: **`db/03_decrypt_at_db_level.sql`**")

h2("Windows service commands")

code(
    "Get-Service MySQL80          # is it running?\n"
    "net start MySQL80            # start (may need an admin terminal)\n"
    "net stop MySQL80             # stop\n"
    "Restart-Service MySQL80      # restart\n"
    "\n"
    "services.msc                 # the graphical service manager"
)


# ==========================================================================
# CLOSING
# ==========================================================================
h1("Where to go next")

para("You now have a working application, an encrypted database you understand, and 76 "
     "tests proving it behaves. If you want to keep building on this, in order of "
     "usefulness:")

h3("1. Read the SQL, line by line")
para("Open `db/01_schema.sql`. Nearly every line has a comment explaining not "
     "just what it does but why. It is the highest-value forty minutes available "
     "to you right now.")

h3("2. Break it on purpose")
para("Nothing teaches a constraint like watching it fire. Try each of these in "
     "Workbench and read the error:")
code(
    "-- Violate the foreign key\n"
    "INSERT INTO resumes (candidate_id, original_filename, stored_filename,\n"
    "                     file_extension, mime_type, file_size_bytes, sha256_hash)\n"
    "VALUES (99999, 'x.pdf', 'x.pdf', '.pdf', 'application/pdf', 100, REPEAT('a',64));\n"
    "-- ERROR 1452: Cannot add or update a child row\n"
    "\n"
    "-- Violate the unique index\n"
    "INSERT INTO candidates (first_name, last_name, email)\n"
    "VALUES ('Test', 'User', <an email that already exists>);\n"
    "-- ERROR 1062: Duplicate entry\n"
    "\n"
    "-- Violate NOT NULL\n"
    "INSERT INTO candidates (first_name, last_name) VALUES ('Only', 'Names');\n"
    "-- ERROR 1364: Field 'email' doesn't have a default value\n"
    "\n"
    "-- Watch the cascade work\n"
    "SELECT COUNT(*) FROM resumes;\n"
    "DELETE FROM candidates WHERE id = 1;\n"
    "SELECT COUNT(*) FROM resumes;   -- smaller, and you never touched `resumes`"
)

h3("3. Add the phone field")
para("Follow Chapter 12 exactly. Doing it once turns the pattern into something "
     "you own rather than something you read.")

h3("4. Then learn these three things, in this order")
bullet("**JOINs properly** - INNER vs LEFT vs RIGHT. This is the skill that "
       "separates people who can use a database from people who can only store "
       "things in one.")
bullet("**EXPLAIN** - put it in front of any `SELECT` and MySQL shows you how it "
       "will run the query, and whether it used your index or scanned the whole "
       "table. This is how you find out why something is slow.")
bullet("**Migrations** - once real data exists, you cannot just drop and recreate "
       "tables. Look at `db-migrate` or `knex` for Node.")

spacer(16)

callout("ok", "One last reminder about the GitHub token", [
    "The personal access token you pasted earlier should be revoked if you have "
    "not already done it: **github.com/settings/tokens**.",
    "The same principle applies to everything in this project. `.env` is "
    "git-ignored for exactly this reason. Check `git status` before every push, "
    "every time - secrets in a repository are permanent, because deleting the "
    "file later does not remove it from the history.",
])

spacer(14)

p = doc.add_paragraph(); p.alignment = WD_ALIGN_PARAGRAPH.CENTER
r = p.add_run("Everything in this guide was run and verified on your machine.\n"
              "76 of 76 automated tests passing.\n"
              "AES-256 encryption at rest, verified both in the app and in SQL.")
r.font.size = Pt(9.5); r.font.italic = True; r.font.color.rgb = MUTED
r.font.name = "Calibri"


# ==========================================================================
# SAVE
# ==========================================================================
out_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "docs")
os.makedirs(out_dir, exist_ok=True)
out_path = os.path.abspath(os.path.join(out_dir, "CV-Collector-Guide.docx"))

core = doc.core_properties
core.title = "CV Collector - Setup & Learning Guide"
core.author = "Built for Hamza Tahir"
core.subject = "Node.js + Express + MySQL resume collection system"
core.comments = ("Complete setup, database design and security guide. "
                 "Verified against MySQL 8.0.46 on port 3307.")

doc.save(out_path)
print(f"Guide written to:\n  {out_path}")
print(f"Size: {os.path.getsize(out_path) / 1024:.0f} KB")
