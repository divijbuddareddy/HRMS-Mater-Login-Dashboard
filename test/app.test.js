'use strict';
const test = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { createHandler } = require('../src/app');
const { codeAt, base32Encode } = require('../src/totp');

const SECRET = base32Encode(Buffer.from('12345678901234567890'));
const ORIGIN = 'http://hrms.test';

test('TOTP matches the RFC 6238 vector', () => {
  assert.strictEqual(codeAt(SECRET, Math.floor(59 / 30)), '287082');
});

async function setup() {
  const accessLog = [];
  const base = { tenantId: 't1', tenantStatus: 'ACTIVE', status: 'ACTIVE', mustChangePassword: false, roles: ['COMPANY_ADMIN'], permissions: [] };
  const targets = {
    ok: { ...base, id: 'ok', email: 'a@x.test' },
    temp: { ...base, id: 'temp', email: 'b@x.test', mustChangePassword: true },
    employee: { ...base, id: 'employee', email: 'c@x.test', roles: ['EMPLOYEE'] },
    owner: { ...base, id: 'owner', email: 'o@x.test', roles: ['PLATFORM_SUPER_ADMIN', 'COMPANY_ADMIN'] },
  };
  const admin = { id: 'root', email: 'root@x.test', passwordHash: await bcrypt.hash('pw', 4) };
  const db = {
    findSuperAdmin: async (e) => (e === admin.email ? admin : null),
    listAdmins: async () => [{ ...targets.ok, userId: 'ok', userStatus: 'ACTIVE', tenantName: '<Acme>', slug: 'acme' }],
    findTarget: async (id) => targets[id] || null,
    recordAccess: async (r) => accessLog.push(r),
  };
  const server = http.createServer(createHandler({ db, config: { jwtSecret: 's', adminEmail: admin.email, totpSecret: SECRET, origin: ORIGIN } }));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${server.address().port}`;
  const post = (path, form, cookie = '', origin = ORIGIN) =>
    fetch(url + path, { method: 'POST', redirect: 'manual', headers: { origin, cookie }, body: new URLSearchParams(form) });
  const code = () => codeAt(SECRET, Math.floor(Date.now() / 30000));
  const signIn = () => post('/console/login', { email: admin.email, password: 'pw', code: code() });
  return { server, url, post, code, signIn, accessLog };
}

test('sign-in needs the right password, code and origin, and a code works once', async (t) => {
  const { server, post, code, signIn } = await setup();
  t.after(() => server.close());
  assert.strictEqual((await post('/console/login', { email: 'root@x.test', password: 'no', code: code() })).status, 401);
  assert.strictEqual((await post('/console/login', { email: 'root@x.test', password: 'pw', code: '000000' })).status, 401);
  assert.strictEqual((await post('/console/login', {}, '', 'http://evil.test')).status, 403);
  assert.strictEqual((await signIn()).status, 303);
  assert.strictEqual((await signIn()).status, 401);
});

test('repeated failures are locked out', async (t) => {
  const { server, post, signIn } = await setup();
  t.after(() => server.close());
  for (let i = 0; i < 5; i++) await post('/console/login', { email: 'root@x.test', password: 'no', code: '000000' });
  assert.strictEqual((await signIn()).status, 429);
});

test('entering a company admin issues a logged, 30 minute HRMS session', async (t) => {
  const { server, url, post, signIn, accessLog } = await setup();
  t.after(() => server.close());
  const cookie = (await signIn()).headers.get('set-cookie').split(';')[0];
  const html = await (await fetch(url + '/console', { headers: { cookie } })).text();
  assert.ok(html.includes('&lt;Acme&gt;'));
  const csrf = /name="csrf" value="([a-f0-9]+)"/.exec(html)[1];

  assert.strictEqual((await post('/console/enter', { csrf: 'bad', userId: 'ok' }, cookie)).status, 403);
  assert.strictEqual((await post('/console/enter', { csrf, userId: 'temp' }, cookie)).status, 409);
  assert.strictEqual((await post('/console/enter', { csrf, userId: 'employee' }, cookie)).status, 404);
  assert.strictEqual((await post('/console/enter', { csrf, userId: 'owner' }, cookie)).status, 404);
  assert.strictEqual(accessLog.length, 0);

  const res = await post('/console/enter', { csrf, userId: 'ok' }, cookie);
  assert.strictEqual(res.headers.get('location'), '/dashboard');
  const claims = jwt.verify(/token=([^;]+)/.exec(res.headers.get('set-cookie'))[1], 's');
  assert.strictEqual(claims.userId, 'ok');
  assert.strictEqual(claims.exp - claims.iat, 1800);
  assert.strictEqual(accessLog.length, 1);
});

test('nothing is reachable without signing in', async (t) => {
  const { server, url, post, accessLog } = await setup();
  t.after(() => server.close());
  assert.ok((await (await fetch(url + '/console')).text()).includes('6-digit code'));
  assert.strictEqual((await post('/console/enter', { userId: 'ok' })).headers.get('location'), '/console');
  assert.strictEqual(accessLog.length, 0);
});
