const crypto = require('crypto');
const express = require('express');
const bcrypt = require('bcryptjs');
const { parseBalance, balanceAt, ensureBalanceSchedule } = require('./portfolioBalance');

const TOKEN_LIFETIME_SECONDS = 60 * 60;
const PASSWORD_HASH_COST = 12;
const PIN_PATTERN = /^\d{6}$/;
const MIN_PASSWORD_LENGTH = 8;
const MAX_PASSWORD_BYTES = 72;
// An encrypted keystore is a few kilobytes of JSON; the cap keeps a malformed
// payload from bloating the account document.
const MAX_VAULT_LENGTH = 64 * 1024;
const MAX_VAULT_ADDRESSES = 40;
const VAULT_ADDRESS_KEY_PATTERN = /^[a-zA-Z0-9_-]{1,40}$/;

/**
 * Normalises the per-network address map stored beside the vault, dropping
 * anything that is not a short string.
 */
const sanitizeVaultAddresses = (value) => {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return {};
  return Object.fromEntries(
    Object.entries(value)
      .filter(([key, address]) =>
        VAULT_ADDRESS_KEY_PATTERN.test(key) && typeof address === 'string' && address.trim().length > 0
      )
      .slice(0, MAX_VAULT_ADDRESSES)
      .map(([key, address]) => [key, address.trim().slice(0, 128)])
  );
};

const encodeTokenPart = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');

const createToken = (userId, secret, now = Date.now()) => {
  const issuedAt = Math.floor(now / 1000);
  const header = encodeTokenPart({ alg: 'HS256', typ: 'JWT' });
  const payload = encodeTokenPart({
    sub: String(userId),
    iat: issuedAt,
    exp: issuedAt + TOKEN_LIFETIME_SECONDS,
  });
  const content = `${header}.${payload}`;
  const signature = crypto.createHmac('sha256', secret).update(content).digest('base64url');
  return `${content}.${signature}`;
};

const verifyToken = (token, secret, now = Date.now()) => {
  const parts = token.split('.');
  if (parts.length !== 3) return null;

  const [headerPart, payloadPart, signaturePart] = parts;
  const content = `${headerPart}.${payloadPart}`;
  const expected = crypto.createHmac('sha256', secret).update(content).digest();
  let actual;
  try {
    actual = Buffer.from(signaturePart, 'base64url');
  } catch {
    return null;
  }
  if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) return null;

  try {
    const header = JSON.parse(Buffer.from(headerPart, 'base64url').toString('utf8'));
    const payload = JSON.parse(Buffer.from(payloadPart, 'base64url').toString('utf8'));
    if (header.alg !== 'HS256' || typeof payload.sub !== 'string' ||
        typeof payload.exp !== 'number' || payload.exp <= Math.floor(now / 1000)) {
      return null;
    }
    return payload;
  } catch {
    return null;
  }
};

/**
 * Keyed digest used to look an account up without an email address. The digest
 * is scoped per credential type so a password can never collide with a code.
 */
const credentialLookup = (secret, scope, value) =>
  crypto.createHmac('sha256', secret).update(`${scope}:${value}`).digest('hex');

const toProfile = (user, now = Date.now()) => ({
  id: String(user._id),
  name: user.name || '',
  hasPin: Boolean(user.pinHash),
  balance: balanceAt(user, now),
  // Whether the encrypted keystore is on the server, so a device that has never
  // seen this wallet knows it can fetch one instead of asking for a restore.
  hasVault: Boolean(user.vault),
});

const asyncRoute = (handler) => (request, response, next) => {
  Promise.resolve(handler(request, response, next)).catch(next);
};

const readBearerToken = (request) => {
  const authorization = request.get('authorization') || '';
  return authorization.startsWith('Bearer ') ? authorization.slice(7) : '';
};

const createAuthRouter = ({ User, jwtSecret, now = Date.now }) => {
  if (!User) throw new Error('A user model is required to create the authentication routes.');
  if (!jwtSecret) throw new Error('JWT_SECRET is required to create the authentication routes.');

  const router = express.Router();

  router.post('/register', asyncRoute(async (request, response) => {
    const body = request.body;
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return response.status(400).json({ error: 'Request body must be an object.' });
    }
    const password = typeof body.password === 'string' ? body.password : '';
    const name = typeof body.name === 'string' ? body.name.trim() : '';
    const passwordBytes = Buffer.byteLength(password, 'utf8');
    if (password.length < MIN_PASSWORD_LENGTH || passwordBytes > MAX_PASSWORD_BYTES) {
      return response.status(400).json({ error: 'Password must contain at least 8 characters and no more than 72 UTF-8 bytes.' });
    }
    if (name.length > 80) {
      return response.status(400).json({ error: 'Name must be 80 characters or fewer.' });
    }

    const passwordHash = await bcrypt.hash(password, PASSWORD_HASH_COST);
    const user = await User.create({
      name,
      passwordHash,
      passwordLookup: credentialLookup(jwtSecret, 'password', password),
    });
    // The headline balance starts at its base amount and grows from today.
    ensureBalanceSchedule(user, now());
    await user.save();
    return response.status(201).json({
      token: createToken(user._id, jwtSecret, now()),
      user: toProfile(user, now()),
    });
  }));

  // A password identifies the account on a new device. A known device can
  // renew its session with its account id and six-digit wallet code.
  router.post('/login', asyncRoute(async (request, response) => {
    const body = request.body;
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return response.status(400).json({ error: 'Enter your six-digit code or wallet password.' });
    }
    const password = typeof body.password === 'string' ? body.password : '';
    const pin = typeof body.pin === 'string' ? body.pin.trim() : '';
    if (!password && !pin) {
      return response.status(400).json({ error: 'Enter your six-digit code or wallet password.' });
    }
    if (pin && !PIN_PATTERN.test(pin)) {
      return response.status(400).json({ error: 'Enter the six-digit code.' });
    }
    if (Buffer.byteLength(password, 'utf8') > MAX_PASSWORD_BYTES) {
      return response.status(400).json({ error: 'Enter your six-digit code or wallet password.' });
    }

    if (pin) {
      const accountId = typeof body.accountId === 'string' ? body.accountId : '';
      if (accountId) {
        if (!/^[a-f\d]{24}$/i.test(accountId)) {
          return response.status(400).json({ error: 'Sign in with your wallet password on this device.' });
        }
        const user = await User.findById(accountId).select('+pinHash');
        const authenticated = user && Boolean(user.pinHash) && (await bcrypt.compare(pin, user.pinHash));
        if (!authenticated) {
          return response.status(401).json({ error: 'That six-digit code is not recognised.' });
        }
        if (ensureBalanceSchedule(user, now())) await user.save();
        return response.json({
          token: createToken(user._id, jwtSecret, now()),
          user: toProfile(user, now()),
        });
      }

      // Older clients send only a code. Keep them working when it identifies a
      // single account, but never choose arbitrarily when accounts share it.
      const matches = await User.find({ pinLookup: credentialLookup(jwtSecret, 'pin', pin) })
        .limit(2)
        .select('+passwordHash +pinHash');
      if (matches.length > 1) {
        return response.status(409).json({
          error: 'That six-digit code is used by more than one account. Sign in with your wallet password.',
        });
      }
      const user = matches[0] || null;
      const authenticated = user && Boolean(user.pinHash) && (await bcrypt.compare(pin, user.pinHash));
      if (!authenticated) {
        return response.status(401).json({ error: 'That six-digit code is not recognised.' });
      }
      if (ensureBalanceSchedule(user, now())) await user.save();
      return response.json({
        token: createToken(user._id, jwtSecret, now()),
        user: toProfile(user, now()),
      });
    }

    const user = await User.findOne({ passwordLookup: credentialLookup(jwtSecret, 'password', password) })
      .select('+passwordHash +pinHash');
    const authenticated = user && (await bcrypt.compare(password, user.passwordHash));
    if (!authenticated) {
      return response.status(401).json({ error: 'That wallet password is not recognised.' });
    }
    // Accounts created before the balance grew on a schedule are seeded here so
    // they start from the base amount rather than a stale zero.
    if (ensureBalanceSchedule(user, now())) await user.save();
    return response.json({
      token: createToken(user._id, jwtSecret, now()),
      user: toProfile(user, now()),
    });
  }));

  // Stores the six-digit code used to open the wallet on a known device.
  router.post('/pin', asyncRoute(async (request, response) => {
    const payload = verifyToken(readBearerToken(request), jwtSecret, now());
    if (!payload) return response.status(401).json({ error: 'Authentication required.' });

    const body = request.body;
    const pin = body && typeof body.pin === 'string' ? body.pin.trim() : '';
    if (!PIN_PATTERN.test(pin)) {
      return response.status(400).json({ error: 'Choose a six-digit code.' });
    }

    const user = await User.findById(payload.sub);
    if (!user) return response.status(401).json({ error: 'Authentication required.' });
    const pinHash = await bcrypt.hash(pin, PASSWORD_HASH_COST);
    user.pinHash = pinHash;
    user.pinLookup = credentialLookup(jwtSecret, 'pin', pin);
    await user.save();
    return response.json({ user: toProfile(user, now()) });
  }));

  router.get('/me', asyncRoute(async (request, response) => {
    const payload = verifyToken(readBearerToken(request), jwtSecret, now());
    if (!payload) return response.status(401).json({ error: 'Authentication required.' });

    const user = await User.findById(payload.sub).select('+pinHash');
    if (!user) return response.status(401).json({ error: 'Authentication required.' });
    if (ensureBalanceSchedule(user, now())) await user.save();
    return response.json({ user: toProfile(user, now()) });
  }));

  // Stores the encrypted keystore on the account so the same wallet opens on
  // any device the owner signs in from. The payload is encrypted with the
  // six-digit code, which the server only holds as a bcrypt hash, so the
  // private keys stay unreadable to the server.
  router.post('/vault', asyncRoute(async (request, response) => {
    const payload = verifyToken(readBearerToken(request), jwtSecret, now());
    if (!payload) return response.status(401).json({ error: 'Authentication required.' });

    const body = request.body;
    const vault = body && typeof body.vault === 'string' ? body.vault : '';
    if (!vault || vault.length > MAX_VAULT_LENGTH) {
      return response.status(400).json({ error: 'A wallet vault is required.' });
    }

    const user = await User.findById(payload.sub);
    if (!user) return response.status(401).json({ error: 'Authentication required.' });
    user.vault = vault;
    user.vaultAddresses = sanitizeVaultAddresses(body && body.addresses);
    await user.save();
    return response.json({ user: toProfile(user, now()) });
  }));

  // Returns the encrypted keystore for the signed-in account. It is useless
  // without the six-digit code, which is never sent to the server in a form it
  // can reverse.
  router.get('/vault', asyncRoute(async (request, response) => {
    const payload = verifyToken(readBearerToken(request), jwtSecret, now());
    if (!payload) return response.status(401).json({ error: 'Authentication required.' });

    const user = await User.findById(payload.sub);
    if (!user) return response.status(401).json({ error: 'Authentication required.' });
    const addresses = user.vaultAddresses instanceof Map
      ? Object.fromEntries(user.vaultAddresses)
      : (user.vaultAddresses && typeof user.vaultAddresses === 'object' ? { ...user.vaultAddresses } : {});
    return response.json({ vault: user.vault || '', addresses });
  }));

  // Stores the headline balance on the account so every device shows the same
  // amount and signing out or removing the wallet never resets it.
  router.post('/balance', asyncRoute(async (request, response) => {
    const payload = verifyToken(readBearerToken(request), jwtSecret, now());
    if (!payload) return response.status(401).json({ error: 'Authentication required.' });

    const body = request.body;
    const amount = parseBalance(body && body.balance);
    if (amount === null) {
      return response.status(400).json({ error: 'Balance must be a number of 0 or more.' });
    }

    const user = await User.findById(payload.sub);
    if (!user) return response.status(401).json({ error: 'Authentication required.' });
    user.balance = amount;
    // Setting the amount by hand restarts the growth schedule from that amount.
    user.balanceBase = amount;
    user.balanceUpdatedAt = new Date(now());
    await user.save();
    return response.json({ user: toProfile(user, now()) });
  }));

  return router;
};

module.exports = { createAuthRouter, createToken, verifyToken, credentialLookup };
