'use strict';
const http = require('node:http');
const { Pool } = require('pg');
const { createHandler } = require('./app');
const { createDb } = require('./db');
const { base32Decode } = require('./totp');

const required = ['DATABASE_URL', 'JWT_SECRET', 'CONSOLE_ADMIN_EMAIL', 'TOTP_SECRET', 'CONSOLE_ORIGIN'];
const missing = required.filter((k) => !process.env[k]);
if (missing.length) {
  console.error('Missing settings: ' + missing.join(', '));
  process.exit(1);
}
if (base32Decode(process.env.TOTP_SECRET).length < 16) {
  console.error('TOTP_SECRET is too short. Create one with: npm run new-totp');
  process.exit(1);
}

// Prisma URLs may carry ?schema=public, which pg ignores.
const pool = new Pool({ connectionString: process.env.DATABASE_URL, max: 3 });
const handler = createHandler({
  db: createDb(pool),
  config: {
    jwtSecret: process.env.JWT_SECRET,
    adminEmail: process.env.CONSOLE_ADMIN_EMAIL,
    totpSecret: process.env.TOTP_SECRET,
    origin: process.env.CONSOLE_ORIGIN.replace(/\/+$/, ''),
  },
});
const port = Number(process.env.PORT || 3100);
http.createServer(handler).listen(port, '127.0.0.1', () => console.log(`console listening on 127.0.0.1:${port}`));
