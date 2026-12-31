'use strict';
// RFC 6238 time-based one-time codes (SHA-1, 6 digits, 30 seconds): works with any authenticator app.
const crypto = require('node:crypto');

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Encode(buf) {
  let bits = '';
  for (const b of buf) bits += b.toString(2).padStart(8, '0');
  return (bits.match(/.{1,5}/g) || []).map((c) => ALPHABET[parseInt(c.padEnd(5, '0'), 2)]).join('');
}

function base32Decode(text) {
  let bits = '';
  for (const ch of text.toUpperCase().replace(/[\s=]/g, '')) {
    const i = ALPHABET.indexOf(ch);
    if (i < 0) throw new Error('TOTP_SECRET is not valid base32');
    bits += i.toString(2).padStart(5, '0');
  }
  return Buffer.from((bits.match(/.{8}/g) || []).map((b) => parseInt(b, 2)));
}

function codeAt(secret, step) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(step));
  const mac = crypto.createHmac('sha1', base32Decode(secret)).update(msg).digest();
  const offset = mac[mac.length - 1] & 0xf;
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 1e6).padStart(6, '0');
}

/** Returns the matching time step, or null. Allows one step of clock drift either way. */
function verifyTotp(secret, code, now = Date.now()) {
  if (!/^\d{6}$/.test(code || '')) return null;
  const current = Math.floor(now / 30000);
  for (const step of [current - 1, current, current + 1]) {
    if (crypto.timingSafeEqual(Buffer.from(codeAt(secret, step)), Buffer.from(code))) return step;
  }
  return null;
}

module.exports = { base32Encode, base32Decode, codeAt, verifyTotp };
