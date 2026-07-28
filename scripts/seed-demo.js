/**
 * scripts/seed-demo.js
 * ---------------------------------------------------------------------------
 * Puts a handful of realistic submissions into the database so there is
 * something to look at in MySQL Workbench or the admin panel.
 *
 *   npm start            (in one terminal)
 *   npm run db:seed      (in another)
 *
 * IMPORTANT: this posts through the REAL HTTP endpoint, exactly like a browser
 * would. It does not INSERT rows directly.
 *
 * Why that matters: going through the API means every row is created by the same
 * code path a real candidate uses - validation, magic-byte checking, hashing,
 * the transaction, the file write. So the data you inspect afterwards is
 * genuinely representative. Hand-written INSERT statements would let you create
 * rows that the application itself would never produce (a file row with no file
 * on disk, for instance), and then you would be studying a fiction.
 */

'use strict';

const fs = require('node:fs');
const path = require('node:path');
const config = require('../src/config');

const BASE_URL = `http://localhost:${config.port}`;
const FIXTURES = path.join(config.projectRoot, 'test-fixtures');

/* Deliberately varied, so the data shows off different behaviours:
 *   - one candidate submits TWICE (a one-to-many relationship you can see)
 *   - a Unicode name (proves utf8mb4 works)
 *   - both PDF and DOCX
 */
const PEOPLE = [
  { firstName: 'Hamza',  lastName: 'Tahir',   email: 'hamza.tahir@example.com',   file: 'sample-cv.pdf'  },
  { firstName: 'Hamza',  lastName: 'Tahir',   email: 'hamza.tahir@example.com',   file: 'updated-cv.pdf' },
  { firstName: 'Ayesha', lastName: 'Khan',    email: 'ayesha.khan@example.com',   file: 'sample-cv.docx' },
  { firstName: 'محمد',   lastName: 'طاہر',    email: 'muhammad.tahir@example.com', file: 'sample-cv.pdf'  },
  { firstName: 'Bilal',  lastName: 'Ahmed',   email: 'bilal.ahmed@example.com',   file: 'sample-cv.docx' },
  { firstName: "Anne-Marie", lastName: "O'Brien", email: 'am.obrien@example.com', file: 'updated-cv.pdf' },
];

async function main() {
  // Fail early with a useful message rather than six confusing errors.
  try {
    const health = await fetch(`${BASE_URL}/api/health`);
    if (!health.ok) throw new Error('unhealthy');
  } catch {
    console.error(`\nCannot reach ${BASE_URL}. Start the server first:  npm start\n`);
    process.exit(1);
  }

  if (!fs.existsSync(FIXTURES)) {
    console.error('\nSample files missing. Run:  npm run fixtures\n');
    process.exit(1);
  }

  console.log(`Posting ${PEOPLE.length} submissions to ${BASE_URL} ...\n`);

  for (const person of PEOPLE) {
    const form = new FormData();
    form.append('firstName', person.firstName);
    form.append('lastName', person.lastName);
    form.append('email', person.email);
    const bytes = fs.readFileSync(path.join(FIXTURES, person.file));
    form.append('resume', new Blob([bytes]), person.file);

    const response = await fetch(`${BASE_URL}/api/submissions`, {
      method: 'POST',
      body: form,
    });
    const body = await response.json().catch(() => ({}));

    const label = `${person.firstName} ${person.lastName}`.padEnd(22);
    if (response.status === 201) {
      const kind = body.message.includes('existing') ? 'added a 2nd version' : 'new candidate';
      console.log(`  201  ${label} ${person.file.padEnd(17)} ${kind}`);
    } else if (response.status === 200) {
      console.log(`  200  ${label} ${person.file.padEnd(17)} duplicate, skipped`);
    } else if (response.status === 429) {
      console.log(`  429  ${label} rate limited - adjust RATE_LIMIT_MAX through a supported vault reseal`);
    } else {
      console.log(`  ${response.status}  ${label} ${JSON.stringify(body.errors || body.error)}`);
    }
  }

  console.log('\nDone. Now try:');
  console.log('  npm run db:check                  (see it from the terminal)');
  console.log(`  ${BASE_URL}/admin      (see it in the browser)`);
  console.log('  MySQL Workbench                   (see it as tables)\n');
}

main().catch((err) => {
  console.error('Seed failed:', err.message);
  process.exit(1);
});
