/**
 * fileSignature.js
 * ---------------------------------------------------------------------------
 * Works out what a file REALLY is by inspecting its first few bytes, instead
 * of believing its name or the MIME type the browser sent.
 *
 * THE PROBLEM THIS SOLVES
 *   Both of these are trivially faked:
 *
 *   1. The file EXTENSION is just characters in a name. Renaming
 *      `virus.exe` to `virus.pdf` takes one keystroke and changes nothing
 *      about the file's contents.
 *
 *   2. The `Content-Type` HEADER is supplied by the CLIENT. multer exposes it
 *      as `file.mimetype`. It is a *claim*, not a fact. Anyone can send
 *      whatever they like:
 *
 *        curl -F "resume=@shell.php;type=application/pdf" http://localhost:3000/...
 *
 *      That is a real, extremely common upload vulnerability. A great many
 *      tutorials check only `file.mimetype` and are therefore wide open.
 *
 * THE FIX: MAGIC NUMBERS
 *   Nearly every real file format begins with a fixed byte sequence that
 *   identifies it - a "magic number" or "file signature". A PDF always starts
 *   with the ASCII characters `%PDF-`. Those bytes are part of the format, so
 *   faking them means actually producing a real file of that type.
 *
 *   We therefore accept a file only when THREE things agree:
 *     (a) the extension is one we allow,
 *     (b) the real bytes match a format we allow, and
 *     (c) (a) and (b) describe the SAME format.
 *   A .pdf whose bytes say DOCX is rejected too - a mismatch means something
 *   is wrong regardless of which side is "safe".
 */

'use strict';

/** ASCII/byte helpers. Buffer.from('%PDF-') === <25 50 44 46 2D>. */
const SIG = {
  PDF: Buffer.from('%PDF-', 'ascii'),

  // DOCX is secretly a ZIP archive containing XML files. So its signature is
  // the ZIP signature: "PK" followed by 03 04. ("PK" = Phil Katz, who created
  // the ZIP format.) That means the signature alone CANNOT tell a .docx apart
  // from a .zip, a .jar, an .xlsx or an .odt - we look inside for that.
  ZIP: Buffer.from([0x50, 0x4b, 0x03, 0x04]),

  // The old binary .doc format (pre-2007) uses Microsoft's "Compound File
  // Binary Format" - effectively a tiny filesystem inside one file.
  OLE2: Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]),
};

/**
 * Markers we look for INSIDE a ZIP to prove it is really a Word document.
 *
 * Why this works: a ZIP stores each entry's PATH uncompressed in a header,
 * even when the entry's contents are compressed. So the literal text
 * "word/document.xml" is always findable in the raw bytes of a real .docx.
 * A .zip full of holiday photos will not contain it.
 */
const DOCX_MARKERS = {
  WORD_DOCUMENT: Buffer.from('word/document.xml', 'ascii'),
  CONTENT_TYPES: Buffer.from('[Content_Types].xml', 'ascii'),
  WORD_DIR: Buffer.from('word/', 'ascii'),
  // If we find these instead, it is a spreadsheet / presentation / OpenOffice
  // doc - all valid files, just not a CV format we accept.
  XL_DIR: Buffer.from('xl/', 'ascii'),
  PPT_DIR: Buffer.from('ppt/', 'ascii'),
  ODF_TEXT: Buffer.from('application/vnd.oasis.opendocument.text', 'ascii'),
};

/**
 * Signatures of formats we do NOT accept. We detect them purely so we can tell
 * the user *what* they actually uploaded, e.g. "That looks like a PNG image."
 * A specific message beats a generic "invalid file" every time.
 */
const KNOWN_OTHER = [
  { name: 'PNG image', sig: Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]) },
  { name: 'JPEG image', sig: Buffer.from([0xff, 0xd8, 0xff]) },
  { name: 'GIF image', sig: Buffer.from('GIF8', 'ascii') },
  { name: 'BMP image', sig: Buffer.from('BM', 'ascii') },
  { name: 'Windows program (.exe/.dll)', sig: Buffer.from('MZ', 'ascii') },
  { name: 'Linux program', sig: Buffer.from([0x7f, 0x45, 0x4c, 0x46]) },
  { name: 'RAR archive', sig: Buffer.from([0x52, 0x61, 0x72, 0x21, 0x1a, 0x07]) },
  { name: '7-Zip archive', sig: Buffer.from([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]) },
  { name: 'GZIP archive', sig: Buffer.from([0x1f, 0x8b]) },
  { name: 'RTF document', sig: Buffer.from('{\\rtf', 'ascii') },
  { name: 'PDF-like but damaged', sig: Buffer.from('%!PS', 'ascii') },
];

/** The formats we accept, and the extension each one must be paired with. */
const ALLOWED = {
  pdf: { extension: '.pdf', mimeType: 'application/pdf', label: 'PDF' },
  doc: {
    extension: '.doc',
    mimeType: 'application/msword',
    label: 'Word 97-2003 document',
  },
  docx: {
    extension: '.docx',
    mimeType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    label: 'Word document',
  },
};

const ALLOWED_EXTENSIONS = Object.values(ALLOWED).map((f) => f.extension);

/** Does `buffer` begin with `signature`? */
function startsWith(buffer, signature) {
  if (buffer.length < signature.length) return false;
  // compare() on a subarray avoids allocating a copy of the slice.
  return buffer.subarray(0, signature.length).compare(signature) === 0;
}

/**
 * Extract the lower-cased extension from a filename, safely.
 *
 * We do NOT use path.extname on the raw user string for the security decision,
 * because a name like "cv.pdf\0.exe" or "cv.PdF " needs normalising first.
 * We also only look after the LAST dot, so "resume.pdf.exe" correctly yields
 * ".exe" and gets rejected - a classic double-extension trick.
 */
function extractExtension(originalName) {
  const cleaned = String(originalName || '')
    .replace(/[ --]/g, '') // kill NUL and other control bytes
    .trim();
  const lastDot = cleaned.lastIndexOf('.');
  if (lastDot === -1 || lastDot === cleaned.length - 1) return '';
  return cleaned.slice(lastDot).toLowerCase();
}

/**
 * Identify the true format of a buffer.
 * @returns {{format: 'pdf'|'doc'|'docx'|null, detectedAs: string}}
 *          `format` is our internal key when it is something we accept,
 *          `detectedAs` is always a human-readable description.
 */
function detectFormat(buffer) {
  // --- PDF ---------------------------------------------------------------
  if (startsWith(buffer, SIG.PDF)) {
    // A real PDF header is "%PDF-1.7" or "%PDF-2.0": a digit must follow the
    // dash. This rejects a text file that merely begins with the characters
    // "%PDF-" as a prank.
    const versionByte = buffer[SIG.PDF.length];
    const isDigit = versionByte >= 0x30 && versionByte <= 0x39;
    if (!isDigit) {
      return { format: null, detectedAs: 'a damaged or fake PDF (bad version header)' };
    }
    return { format: 'pdf', detectedAs: 'PDF' };
  }

  // --- OLE2 / legacy .doc ------------------------------------------------
  if (startsWith(buffer, SIG.OLE2)) {
    // OLE2 is also used by .xls and .msi, so confirm a Word stream is present.
    // Stream names inside OLE2 are stored as UTF-16 Little Endian, i.e. every
    // ASCII letter is followed by a 0x00 byte. So we search for "W\0o\0r\0d\0..."
    const wordStream = Buffer.from('WordDocument', 'utf16le');
    if (buffer.includes(wordStream)) {
      return { format: 'doc', detectedAs: 'Word 97-2003 document' };
    }
    if (buffer.includes(Buffer.from('Workbook', 'utf16le'))) {
      return { format: null, detectedAs: 'an Excel 97-2003 spreadsheet' };
    }
    return {
      format: null,
      detectedAs: 'an old Microsoft Office file, but not a Word document',
    };
  }

  // --- ZIP-based: could be docx, xlsx, pptx, odt, or just a zip -----------
  if (startsWith(buffer, SIG.ZIP)) {
    if (
      buffer.includes(DOCX_MARKERS.WORD_DOCUMENT) ||
      (buffer.includes(DOCX_MARKERS.CONTENT_TYPES) && buffer.includes(DOCX_MARKERS.WORD_DIR))
    ) {
      return { format: 'docx', detectedAs: 'Word document' };
    }
    if (buffer.includes(DOCX_MARKERS.ODF_TEXT)) {
      return {
        format: null,
        detectedAs: 'an OpenDocument (.odt) file - please export it as PDF or DOCX',
      };
    }
    if (buffer.includes(DOCX_MARKERS.XL_DIR)) {
      return { format: null, detectedAs: 'an Excel spreadsheet (.xlsx)' };
    }
    if (buffer.includes(DOCX_MARKERS.PPT_DIR)) {
      return { format: null, detectedAs: 'a PowerPoint presentation (.pptx)' };
    }
    return {
      format: null,
      detectedAs: 'a ZIP archive, not a Word document (renaming a .zip to .docx does not work)',
    };
  }

  // --- Something we recognise but do not want -----------------------------
  for (const candidate of KNOWN_OTHER) {
    if (startsWith(buffer, candidate.sig)) {
      return { format: null, detectedAs: `a ${candidate.name}` };
    }
  }

  // --- No signature at all ------------------------------------------------
  // Plain text, source code, a script, or random bytes. None are CVs.
  return { format: null, detectedAs: 'an unrecognised file type' };
}

/**
 * The full gate. Returns an accept/reject decision with a user-facing message.
 *
 * @param {{originalname: string, buffer: Buffer, mimetype: string}} file
 *        A multer file held in memory (see routes/submissions.js for why we
 *        keep it in memory rather than writing it to disk first).
 * @returns {{ok: true, extension: string, mimeType: string, label: string} |
 *           {ok: false, message: string}}
 */
function inspectResume(file) {
  if (!file || !Buffer.isBuffer(file.buffer)) {
    return { ok: false, message: 'No file was received.' };
  }

  // CHECK 1: not empty. A 0-byte file passes every signature check by
  // accident (there is nothing to contradict) so test this first.
  if (file.buffer.length === 0) {
    return { ok: false, message: 'The file is empty (0 bytes).' };
  }

  // CHECK 2: big enough to be a real document. A valid PDF cannot be 30 bytes.
  // This catches truncated/failed uploads that would otherwise be stored as
  // unopenable junk.
  if (file.buffer.length < 100) {
    return {
      ok: false,
      message: 'The file is too small to be a real CV - it looks truncated or corrupt.',
    };
  }

  // CHECK 3: the extension must be one we allow.
  const extension = extractExtension(file.originalname);
  if (extension === '') {
    return {
      ok: false,
      message: `The file has no extension. Please upload a ${ALLOWED_EXTENSIONS.join(', ')} file.`,
    };
  }
  if (!ALLOWED_EXTENSIONS.includes(extension)) {
    return {
      ok: false,
      message: `"${extension}" files are not accepted. Please upload a ${ALLOWED_EXTENSIONS.join(', ')} file.`,
    };
  }

  // CHECK 4: the real bytes must be a format we allow.
  const { format, detectedAs } = detectFormat(file.buffer);
  if (format === null) {
    return {
      ok: false,
      message:
        `The file is named "${extension}" but its contents are ${detectedAs}. ` +
        `Please upload a genuine ${ALLOWED_EXTENSIONS.join(', ')} file.`,
    };
  }

  // CHECK 5: extension and contents must AGREE.
  // .doc and .docx are different formats; a real .docx renamed to .doc will
  // not open correctly in older Word, so we do not quietly allow the mismatch.
  const spec = ALLOWED[format];
  if (spec.extension !== extension) {
    return {
      ok: false,
      message:
        `This file is really a ${spec.label} but it is named "${extension}". ` +
        `Please rename it to "${spec.extension}" and upload it again.`,
    };
  }

  return {
    ok: true,
    extension,
    // We store OUR verified MIME type, never file.mimetype from the request.
    // This is what we later send in the download response, so a spoofed value
    // can never influence how a browser renders the file.
    mimeType: spec.mimeType,
    label: spec.label,
  };
}

module.exports = {
  inspectResume,
  detectFormat,
  extractExtension,
  ALLOWED_EXTENSIONS,
  ALLOWED,
};
