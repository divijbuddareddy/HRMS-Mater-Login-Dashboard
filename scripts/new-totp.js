'use strict';
const crypto = require('node:crypto');
const { base32Encode } = require('../src/totp');

const secret = base32Encode(crypto.randomBytes(20));
console.log('TOTP_SECRET=' + secret);
console.log('Add to your authenticator app (enter the key manually, time based):', secret);
