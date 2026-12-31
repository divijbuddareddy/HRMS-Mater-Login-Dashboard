'use strict';

const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

const STYLE = `
body{font-family:system-ui,sans-serif;margin:0;background:#f5f6f8;color:#1c2330}
main{max-width:860px;margin:0 auto;padding:24px 16px}
header{display:flex;justify-content:space-between;align-items:center;gap:12px}
h1{font-size:22px}h2{font-size:17px;margin:24px 0 8px}
.card{background:#fff;border:1px solid #dde1e7;border-radius:10px;padding:4px 16px}
.row{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:12px 0;border-top:1px solid #eef0f3}
.row:first-child{border-top:0}.muted{color:#667085;font-size:13px}
button{background:#1d4ed8;color:#fff;border:0;border-radius:6px;padding:9px 16px;cursor:pointer;font-size:14px}
button[disabled]{background:#c3c9d4;cursor:not-allowed}
.login{max-width:340px;margin:60px auto;padding:20px}
.login input{width:100%;box-sizing:border-box;padding:9px;margin:4px 0 12px;border:1px solid #c3c9d4;border-radius:6px}
.error{color:#b42318}`;

const page = (body) => `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>Master login</title><style>${STYLE}</style></head><body><main>${body}</main></body></html>`;

const loginPage = (error) => page(`
<form class="card login" method="post" action="/console/login">
  <h1>Master login</h1>
  ${error ? `<p class="error">${esc(error)}</p>` : ''}
  <label>Super admin email<input name="email" type="email" required autocomplete="username"></label>
  <label>Password<input name="password" type="password" required autocomplete="current-password"></label>
  <label>6-digit code<input name="code" inputmode="numeric" pattern="\\d{6}" required autocomplete="one-time-code"></label>
  <button>Sign in</button>
</form>`);

/** Why an admin cannot be entered, or null when they can. */
function blockedReason(a) {
  if (['SUSPENDED', 'ARCHIVED'].includes(a.tenantStatus)) return 'Company is ' + a.tenantStatus.toLowerCase();
  if ((a.userStatus ?? a.status) !== 'ACTIVE') return 'Account is not active';
  if (a.mustChangePassword) return 'Has not set their own password yet';
  return null;
}

function dashboardPage(admins, csrf) {
  const companies = new Map();
  for (const a of admins) {
    if (!companies.has(a.tenantId)) companies.set(a.tenantId, []);
    companies.get(a.tenantId).push(a);
  }
  const sections = [...companies.values()].map((list) => `
<h2>${esc(list[0].tenantName)} <span class="muted">${esc(list[0].slug)}</span></h2>
<div class="card">${list.map((a) => {
    const blocked = blockedReason(a);
    return `<div class="row"><div><strong>${esc(a.displayName || a.email)}</strong>
<div class="muted">${esc(a.email)} &middot; ${esc(a.roles.join(', '))}${blocked ? ' &middot; ' + esc(blocked) : ''}</div></div>
<form method="post" action="/console/enter"><input type="hidden" name="csrf" value="${esc(csrf)}">
<input type="hidden" name="userId" value="${esc(a.userId)}"><button${blocked ? ' disabled' : ''}>Log in</button></form></div>`;
  }).join('')}</div>`).join('');

  return page(`
<header><h1>Company admins</h1>
<form method="post" action="/console/logout"><input type="hidden" name="csrf" value="${esc(csrf)}"><button>Sign out</button></form></header>
<p class="muted">Logging in opens the HRMS as that person for 30 minutes. Anything you change is recorded under their name.</p>
${sections || '<p>No company admins found.</p>'}`);
}

module.exports = { loginPage, dashboardPage, blockedReason, page, esc };
