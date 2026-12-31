'use strict';
const crypto = require('node:crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { verifyTotp } = require('./totp');
const { loginPage, dashboardPage, blockedReason, page, esc } = require('./views');

const CONSOLE_TTL_MS = 15 * 60 * 1000;
const HRMS_SESSION_SECONDS = 30 * 60;
const MAX_FAILURES = 5;
const LOCK_MS = 15 * 60 * 1000;

function createHandler({ db, config }) {
  const sessions = new Map(); // id -> { admin, csrf, expires }
  const failures = new Map(); // ip -> { count, at }
  let lastTotpStep = 0; // a code works only once
  const secure = config.origin.startsWith('https://') ? '; Secure' : '';
  const consoleCookie = (value, maxAge) =>
    `console_session=${value}; Path=/console; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${secure}`;

  const send = (res, status, html, headers = {}) => {
    res.writeHead(status, {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'same-origin',
      ...headers,
    });
    res.end(html);
  };
  const redirect = (res, to, headers = {}) => send(res, 303, '', { Location: to, ...headers });
  const message = (res, status, text) => send(res, status, page(`<p>${esc(text)}</p><p><a href="/console">Back</a></p>`));

  async function readForm(req) {
    let body = '';
    for await (const chunk of req) {
      body += chunk;
      if (body.length > 10000) throw new Error('Request too large');
    }
    return Object.fromEntries(new URLSearchParams(body));
  }

  function session(req) {
    const id = /(?:^|;\s*)console_session=([a-f0-9]{64})/.exec(req.headers.cookie || '')?.[1];
    const s = id && sessions.get(id);
    if (!s) return null;
    if (s.expires < Date.now()) {
      sessions.delete(id);
      return null;
    }
    return { id, ...s };
  }

  async function login(req, res, ip) {
    const f = failures.get(ip);
    if (f && f.count >= MAX_FAILURES && Date.now() - f.at < LOCK_MS) {
      return send(res, 429, loginPage('Too many failed attempts. Try again in 15 minutes.'));
    }
    const form = await readForm(req);
    const email = (form.email || '').trim().toLowerCase();
    const admin = email === config.adminEmail.toLowerCase() ? await db.findSuperAdmin(email) : null;
    const passwordOk = admin ? await bcrypt.compare(form.password || '', admin.passwordHash) : false;
    const step = verifyTotp(config.totpSecret, form.code);
    if (!passwordOk || step === null || step <= lastTotpStep) {
      const recent = f && Date.now() - f.at < LOCK_MS ? f.count : 0;
      failures.set(ip, { count: recent + 1, at: Date.now() });
      console.warn(`console: failed sign-in from ${ip}`);
      return send(res, 401, loginPage('Sign-in failed.'));
    }
    lastTotpStep = step;
    failures.delete(ip);
    const id = crypto.randomBytes(32).toString('hex');
    sessions.set(id, {
      admin: { id: admin.id, email: admin.email },
      csrf: crypto.randomBytes(32).toString('hex'),
      expires: Date.now() + CONSOLE_TTL_MS,
    });
    return redirect(res, '/console', { 'Set-Cookie': consoleCookie(id, CONSOLE_TTL_MS / 1000) });
  }

  async function enter(req, res, s, form, ip) {
    const target = await db.findTarget(form.userId || '');
    if (!target || target.roles.includes('PLATFORM_SUPER_ADMIN') || !target.roles.some((r) => ['COMPANY_ADMIN', 'HR_ADMIN'].includes(r))) {
      return message(res, 404, 'That account is not a company admin.');
    }
    const blocked = blockedReason(target);
    if (blocked) return message(res, 409, blocked);
    // Re-check on every use: the super admin may have been disabled since signing in.
    if (!(await db.findSuperAdmin(s.admin.email))) return message(res, 403, 'Your super admin access has been removed.');

    await db.recordAccess({ admin: s.admin, target, ip, userAgent: req.headers['user-agent'] || null });

    // Same payload the HRMS login puts in its token, but short lived.
    const token = jwt.sign(
      {
        userId: target.id,
        tenantId: target.tenantId,
        email: target.email,
        employeeId: target.employeeId ?? undefined,
        roles: target.roles,
        permissions: target.permissions,
        departmentId: target.departmentId,
        branchLocationId: target.branchLocationId,
        legalEntityId: target.legalEntityId,
      },
      config.jwtSecret,
      { expiresIn: HRMS_SESSION_SECONDS }
    );
    return redirect(res, '/dashboard', {
      'Set-Cookie': `token=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${HRMS_SESSION_SECONDS}${secure}`,
    });
  }

  return async function handler(req, res) {
    try {
      const path = new URL(req.url, 'http://localhost').pathname.replace(/\/+$/, '');
      const ip = req.headers['x-real-ip'] || req.socket?.remoteAddress || 'unknown';

      if (req.method === 'GET' && path === '/console') {
        const s = session(req);
        return send(res, 200, s ? dashboardPage(await db.listAdmins(), s.csrf) : loginPage());
      }
      if (req.method !== 'POST') return message(res, 404, 'Not found.');
      if (req.headers.origin !== config.origin) return message(res, 403, 'Request refused.');
      if (path === '/console/login') return await login(req, res, ip);

      const s = session(req);
      if (!s) return redirect(res, '/console');
      const form = await readForm(req);
      if (form.csrf !== s.csrf) return message(res, 403, 'Request refused.');
      if (path === '/console/enter') return await enter(req, res, s, form, ip);
      if (path === '/console/logout') {
        sessions.delete(s.id);
        return redirect(res, '/console', { 'Set-Cookie': consoleCookie('', 0) });
      }
      return message(res, 404, 'Not found.');
    } catch (error) {
      console.error('console error:', error.message);
      return message(res, 500, 'Something went wrong.');
    }
  };
}

module.exports = { createHandler };
