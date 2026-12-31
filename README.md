# HRMS master login dashboard

A small, separate app that lists every company's admins and signs the platform super admin in as
one of them, without their password. The HRMS code is not changed.

## How it works
- Served at `/console` on the same address as the HRMS, so it can set the HRMS session cookie.
- Sign in with the super admin's HRMS password **and** a 6-digit authenticator code.
- "Log in" writes to `SupportImpersonationLog` and `AuditLog`, then issues a 30 minute HRMS session.

## Limits
- No "viewing as" banner and no view-only mode: that would need a change in the HRMS itself.
- Changes made during a session are recorded under that admin's name.
- Accounts still on a temporary password, inactive accounts and suspended companies are blocked.
- Logging in replaces your own HRMS session in that browser.

## Setup on the server
1. Copy this folder to `/home/hrms/console` and run `npm ci --omit=dev`.
2. Create `.env` from `.env.example` (mode 600). Run `npm run new-totp` and add the key to an authenticator app.
3. Install `deploy/hrms-console.service`, then `systemctl enable --now hrms-console`.
4. Add `deploy/nginx-console.conf` to the HRMS nginx site, run `nginx -t`, then reload.

`JWT_SECRET` and the database password give access to every company. Keep them only in `.env` on the server.
