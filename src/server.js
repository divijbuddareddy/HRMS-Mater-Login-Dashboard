'use strict';
const http = require('node:http');
const { Pool } = require('pg');
const { createHandler } = require('./app');
const { createDb } = require('./db');

const required = ['DATABASE_URL', 'JWT_SECRET', 'CONSOLE_ADMIN_EMAIL', 'CONSOLE_ORIGIN'];
const missing = required.filter((k) => !process.env[k]);
if (missing.length) {
  console.error('Missing settings: ' + missing.join(', '));
  process.exit(1);
}

// Prisma URLs may carry ?schema=public, which pg ignores.
const pool = new Pool({ connectionString: process.env.DATABASE_URL, max: 3 });
const handler = createHandler({
  db: createDb(pool),
  config: {
    jwtSecret: process.env.JWT_SECRET,
    adminEmail: process.env.CONSOLE_ADMIN_EMAIL,
    origin: process.env.CONSOLE_ORIGIN.replace(/\/+$/, ''),
  },
});
const port = Number(process.env.PORT || 3190);
http.createServer(handler).listen(port, '127.0.0.1', () => console.log(`console listening on 127.0.0.1:${port}`));
