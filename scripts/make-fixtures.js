/**
 * scripts/make-fixtures.js
 * ---------------------------------------------------------------------------
 * Builds a folder of sample files in test-fixtures/ - some genuine, some
 * deliberately broken - so the upload validation can be tested properly.
 *
 *   node scripts/make-fixtures.js
 *
 * The good ones are real, openable files: drag test-fixtures/sample-cv.pdf onto
 * the form and it works. The bad ones each break exactly one rule, so when the
 * server rejects one you know precisely which check fired.
 *
 * Everything is generated in plain JavaScript with no extra packages, which is
 * also a decent tour of what a PDF and a DOCX actually are underneath.
 */

'use strict';

const fs = require('node:fs');
const path = require('node:path');

const OUT_DIR = path.join(__dirname, '..', 'test-fixtures');

/* ===========================================================================
 * CRC-32
 *
 * The ZIP format stores a CRC-32 checksum of every entry so a reader can detect
 * corruption. Node has zlib.crc32 in newer versions, but implementing it is 15
 * lines and works on every version - worth avoiding the compatibility question.
 * ======================================================================== */
let crcTable = null;

function buildCrcTable() {
  const table = new Int32Array(256);
  for (let n = 0; n < 256; n += 1) {
    let c = n;
    for (let k = 0; k < 8; k += 1) {
      // 0xEDB88320 is the standard reversed CRC-32 polynomial.
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c;
  }
  return table;
}

function crc32(buffer) {
  if (crcTable === null) crcTable = buildCrcTable();
  let crc = -1;
  for (let i = 0; i < buffer.length; i += 1) {
    crc = (crc >>> 8) ^ crcTable[(crc ^ buffer[i]) & 0xff];
  }
  // >>> 0 forces an unsigned 32-bit result; JS bitwise ops produce signed ints.
  return (crc ^ -1) >>> 0;
}

/* ===========================================================================
 * A minimal ZIP writer (STORE method - no compression)
 *
 * A ZIP file is: [entry data...] [central directory...] [end record].
 * We use compression method 0 ("store", i.e. raw bytes) because compressing is
 * irrelevant here and storing keeps the code readable.
 *
 * This is exactly the structure that makes a .docx work: a .docx IS a zip whose
 * entries are XML files. It is also why fileSignature.js can find the literal
 * text "word/document.xml" in the raw bytes - ZIP never compresses the entry
 * NAMES, only their contents.
 * ======================================================================== */
function createZip(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  // A fixed DOS timestamp (2026-01-01 00:00). Using a constant instead of "now"
  // makes the generated files byte-for-byte reproducible, so their SHA-256 hashes
  // are stable across runs - which the duplicate-detection test relies on.
  const dosTime = 0;
  const dosDate = ((2026 - 1980) << 9) | (1 << 5) | 1;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, 'utf8');
    const dataBuf = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data, 'utf8');
    const checksum = crc32(dataBuf);

    /* --- local file header (30 bytes + filename) --- */
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0); // "PK\x03\x04" signature
    local.writeUInt16LE(20, 4); // version needed to extract (2.0)
    local.writeUInt16LE(0, 6); // general purpose flags
    local.writeUInt16LE(0, 8); // compression method: 0 = stored
    local.writeUInt16LE(dosTime, 10);
    local.writeUInt16LE(dosDate, 12);
    local.writeUInt32LE(checksum, 14);
    local.writeUInt32LE(dataBuf.length, 18); // compressed size
    local.writeUInt32LE(dataBuf.length, 22); // uncompressed size (same, stored)
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28); // extra field length

    localParts.push(local, nameBuf, dataBuf);

    /* --- central directory entry (46 bytes + filename) --- */
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0); // "PK\x01\x02" signature
    central.writeUInt16LE(20, 4); // version made by
    central.writeUInt16LE(20, 6); // version needed
    central.writeUInt16LE(0, 8);
    central.writeUInt16LE(0, 10); // stored
    central.writeUInt16LE(dosTime, 12);
    central.writeUInt16LE(dosDate, 14);
    central.writeUInt32LE(checksum, 16);
    central.writeUInt32LE(dataBuf.length, 20);
    central.writeUInt32LE(dataBuf.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt16LE(0, 30); // extra
    central.writeUInt16LE(0, 32); // comment
    central.writeUInt16LE(0, 34); // disk number start
    central.writeUInt16LE(0, 36); // internal attributes
    central.writeUInt32LE(0, 38); // external attributes
    central.writeUInt32LE(offset, 42); // where the local header sits

    centralParts.push(central, nameBuf);

    offset += local.length + nameBuf.length + dataBuf.length;
  }

  const centralBuf = Buffer.concat(centralParts);

  /* --- end of central directory (22 bytes) --- */
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); // "PK\x05\x06" signature
  end.writeUInt16LE(0, 4); // this disk number
  end.writeUInt16LE(0, 6); // disk with central directory
  end.writeUInt16LE(entries.length, 8); // entries on this disk
  end.writeUInt16LE(entries.length, 10); // total entries
  end.writeUInt32LE(centralBuf.length, 12);
  end.writeUInt32LE(offset, 16); // central directory offset
  end.writeUInt16LE(0, 20); // comment length

  return Buffer.concat([Buffer.concat(localParts), centralBuf, end]);
}

/* ===========================================================================
 * A minimal but genuinely valid PDF
 *
 * A PDF is a set of numbered "objects", followed by an "xref" table listing the
 * exact BYTE OFFSET of each one, so a reader can jump straight to any object
 * without parsing the whole file. Those offsets must be right, which is why we
 * build the string and measure as we go.
 *
 * We use 'latin1' throughout, deliberately: it maps every byte to exactly one
 * character, so string length equals byte length and the offsets stay correct.
 * With 'utf8' a single accented character would occupy two bytes but count as
 * one character, and every offset after it would be wrong.
 * ======================================================================== */
function createPdf(textLines, padToBytes = 0) {
  // Inside a PDF string, ( ) and \ are special and must be escaped.
  const esc = (s) => String(s).replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)');

  // The content stream: PDF's little drawing language.
  //   BT / ET     begin / end text
  //   /F1 13 Tf   use font F1 at 13pt
  //   60 780 Td   move to x=60, y=780 (origin is BOTTOM-left in PDF)
  //   18 TL       set line spacing
  //   (..) Tj     show a string
  //   T*          next line
  const content =
    'BT\n/F1 13 Tf\n60 780 Td\n18 TL\n' +
    textLines.map((line) => `(${esc(line)}) Tj T*`).join('\n') +
    '\nET';

  const objects = [
    // 1: the catalog - the root of the document
    '<< /Type /Catalog /Pages 2 0 R >>',
    // 2: the page tree
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    // 3: the single page. MediaBox is A4 in points (1/72 inch).
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] ' +
      '/Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>',
    // 4: the content stream. /Length must match the byte count exactly.
    `<< /Length ${Buffer.byteLength(content, 'latin1')} >>\nstream\n${content}\nendstream`,
    // 5: the font. Helvetica is one of 14 fonts every PDF reader must provide,
    //    so nothing needs embedding.
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
  ];

  // The header. The second line's high bytes are a convention that tells file
  // transfer tools "this is binary, do not translate line endings".
  let pdf = '%PDF-1.4\n%\xE2\xE3\xCF\xD3\n';

  const offsets = [];
  objects.forEach((body, index) => {
    offsets.push(Buffer.byteLength(pdf, 'latin1')); // record where this object starts
    pdf += `${index + 1} 0 obj\n${body}\nendobj\n`;
  });

  /* Optional padding, used to build the oversized test file. A PDF comment
   * (a line starting with %) is ignored by readers, so the file stays valid
   * however big we make it. We add it BEFORE the xref so the offsets we
   * recorded above are still accurate. */
  if (padToBytes > 0) {
    const currentSize = Buffer.byteLength(pdf, 'latin1') + 400; // rough tail allowance
    const padNeeded = padToBytes - currentSize;
    if (padNeeded > 0) {
      pdf += `%${'P'.repeat(padNeeded - 2)}\n`;
    }
  }

  const xrefOffset = Buffer.byteLength(pdf, 'latin1');

  // The xref table. Every entry is exactly 20 bytes: a 10-digit offset, a
  // 5-digit generation number, a letter, and two spaces. Get the widths wrong
  // and strict readers reject the file.
  pdf += `xref\n0 ${objects.length + 1}\n`;
  pdf += '0000000000 65535 f \n'; // object 0 is always the free-list head
  offsets.forEach((byteOffset) => {
    pdf += `${String(byteOffset).padStart(10, '0')} 00000 n \n`;
  });

  // The trailer tells the reader where to find the xref table it just read.
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\n`;
  pdf += `startxref\n${xrefOffset}\n%%EOF\n`;

  return Buffer.from(pdf, 'latin1');
}

/* ===========================================================================
 * A minimal but genuinely valid DOCX
 *
 * Three XML files in a zip is the smallest thing Word will open:
 *   [Content_Types].xml -> declares what type each part is
 *   _rels/.rels         -> points at the main document part
 *   word/document.xml   -> the actual text
 * ======================================================================== */
function createDocx(paragraphs) {
  // XML has five characters that must be escaped or the file will not parse.
  const esc = (s) =>
    String(s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&apos;');

  const contentTypes =
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n' +
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
    '<Default Extension="xml" ContentType="application/xml"/>' +
    '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>' +
    '</Types>';

  const rels =
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n' +
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
    '<Relationship Id="rId1" ' +
    'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" ' +
    'Target="word/document.xml"/>' +
    '</Relationships>';

  // w:p = paragraph, w:r = run (a stretch of same-formatted text), w:t = the text
  const body = paragraphs
    .map((text) => `<w:p><w:r><w:t xml:space="preserve">${esc(text)}</w:t></w:r></w:p>`)
    .join('');

  const document =
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n' +
    '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">' +
    `<w:body>${body}<w:sectPr><w:pgSz w:w="11906" w:h="16838"/></w:sectPr></w:body>` +
    '</w:document>';

  // [Content_Types].xml must be the FIRST entry in the archive - that is part of
  // the Open Packaging Conventions spec, and some readers rely on it.
  return createZip([
    { name: '[Content_Types].xml', data: contentTypes },
    { name: '_rels/.rels', data: rels },
    { name: 'word/document.xml', data: document },
  ]);
}

/* ===========================================================================
 * Write everything out
 * ======================================================================== */
function main() {
  fs.mkdirSync(OUT_DIR, { recursive: true });

  const written = [];
  const write = (name, buffer, note) => {
    fs.writeFileSync(path.join(OUT_DIR, name), buffer);
    written.push({ file: name, bytes: buffer.length, expected: note });
  };

  /* --- files that SHOULD be accepted ---------------------------------- */

  write(
    'sample-cv.pdf',
    createPdf([
      'HAMZA TAHIR',
      'hamza@example.com  |  Karachi, Pakistan',
      '',
      'EXPERIENCE',
      'Software Engineer, Example Corp  (2024 - present)',
      '  - Built a CV collection system with Node.js and MySQL',
      '  - Designed a normalised schema with foreign key constraints',
      '',
      'SKILLS',
      'JavaScript, Node.js, Express, MySQL, HTML, CSS',
    ]),
    'ACCEPTED (valid PDF)'
  );

  write(
    'sample-cv.docx',
    createDocx([
      'HAMZA TAHIR',
      'hamza@example.com | Karachi, Pakistan',
      '',
      'EXPERIENCE',
      'Software Engineer, Example Corp (2024 - present)',
      'SKILLS',
      'JavaScript, Node.js, Express, MySQL',
    ]),
    'ACCEPTED (valid DOCX)'
  );

  // Different text, therefore different bytes, therefore a different SHA-256.
  // Used to prove that an UPDATED CV from the same email is stored as a second
  // version rather than rejected as a duplicate.
  write(
    'updated-cv.pdf',
    createPdf([
      'HAMZA TAHIR',
      'hamza@example.com  |  Karachi, Pakistan',
      '',
      'UPDATED VERSION - July 2026',
      '',
      'EXPERIENCE',
      'Senior Software Engineer, Example Corp  (2026 - present)',
      'Software Engineer, Example Corp  (2024 - 2026)',
    ]),
    'ACCEPTED (second version for the same email)'
  );

  /* --- files that SHOULD be rejected, one broken rule each ------------ */

  // A Windows executable. "MZ" is the DOS header every .exe starts with.
  // Named .pdf to prove the extension is not what we trust.
  const exeBytes = Buffer.concat([
    Buffer.from('MZ'),
    Buffer.from([0x90, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00]),
    Buffer.from('This program cannot be run in DOS mode.'),
    Buffer.alloc(400, 0x41),
  ]);
  write('fake-cv.pdf', exeBytes, 'REJECTED 415 - .exe renamed to .pdf');

  // A real PNG, renamed .pdf.
  const pngBytes = Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    Buffer.from([0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52]),
    Buffer.alloc(300, 0x00),
  ]);
  write('image-as-cv.pdf', pngBytes, 'REJECTED 415 - PNG renamed to .pdf');

  // A perfectly ordinary zip, renamed .docx. Passes the "PK" signature check but
  // contains no word/document.xml - this is the case that catches out any code
  // relying on the magic number alone.
  write(
    'not-really.docx',
    createZip([
      { name: 'holiday-photo.txt', data: 'Just a text file in a zip. Not a Word document.' },
      { name: 'readme.txt', data: 'x'.repeat(200) },
    ]),
    'REJECTED 415 - plain ZIP renamed to .docx'
  );

  // A real DOCX, but given the .doc extension: contents and extension disagree.
  write(
    'mislabelled.doc',
    createDocx(['This is really a DOCX file but the extension says .doc']),
    'REJECTED 415 - extension/content mismatch'
  );

  // Wrong extension entirely - caught before we even read the bytes.
  write(
    'notes.txt',
    Buffer.from('My CV is attached in another email.\n'.repeat(10)),
    'REJECTED 415 - .txt not allowed'
  );

  // Valid PDF, but padded past the 5 MB limit.
  write('oversized.pdf', createPdf(['This PDF is deliberately too large.'], 6 * 1024 * 1024),
    'REJECTED 413 - larger than 5 MB');

  // Under the 100-byte minimum: a truncated or failed upload.
  write('tiny.pdf', Buffer.from('%PDF-1.4\ntruncated\n%%EOF\n'), 'REJECTED 415 - too small');

  // Zero bytes.
  write('empty.pdf', Buffer.alloc(0), 'REJECTED 415 - empty file');

  console.log(`\nWrote ${written.length} fixtures to ${OUT_DIR}\n`);
  console.table(written);
  console.log(
    'The three "ACCEPTED" files are real and openable - try dragging\n' +
      'test-fixtures/sample-cv.pdf onto the form in your browser.\n'
  );
}

if (require.main === module) main();

module.exports = { createPdf, createDocx, createZip, crc32 };
