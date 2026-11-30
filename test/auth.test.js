const assert = require('node:assert/strict');
const { after, before, test } = require('node:test');
const bcrypt = require('bcryptjs');
const express = require('express');
const { createAuthRouter, credentialLookup } = require('../src/auth');
const mongoose = require('mongoose');
const UserSchemaModel = require('../src/models/User');

const users = new Map();
// Mimics a Mongoose query: thenable and chainable with `.select()`.
const query = (user) => ({
  select: () => Promise.resolve(user),
  then: (resolve, reject) => Promise.resolve(user).then(resolve, reject),
});
const User = {
  async create(record) {
    const user = { _id: String(users.size + 1).padStart(24, '0'), ...record };
    user.save = async () => user;
    users.set(user._id, user);
    return user;
  },
  findOne(filter) {
    const match = [...users.values()].find((user) =>
      (filter.passwordLookup !== undefined && user.passwordLookup === filter.passwordLookup) ||
      (filter.pinLookup !== undefined && user.pinLookup === filter.pinLookup)
    ) || null;
    return {
      select: async () => match,
    };
  },
  find(filter) {
    const matches = [...users.values()].filter((user) =>
      (filter.passwordLookup !== undefined && user.passwordLookup === filter.passwordLookup) ||
      (filter.pinLookup !== undefined && user.pinLookup === filter.pinLookup)
    );
    return {
      limit: (count) => ({
        select: async () => matches.slice(0, count),
      }),
    };
  },
  findById(id) {
    return query(users.get(id) || null);
  },
};

const app = express();
app.use(express.json());
app.use('/api/auth', createAuthRouter({ User, jwtSecret: 'test-secret-with-more-than-thirty-two-characters' }));
let server;
let baseUrl;

before(async () => {
  server = app.listen(0);
  await new Promise((resolve) => server.once('listening', resolve));
  baseUrl = `http://127.0.0.1:${server.address().port}/api/auth`;
});

after(async () => {
  await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
});

test('enables Mongoose filter sanitization and validates user schema fields', async () => {
  assert.equal(mongoose.get('sanitizeFilter'), true);
  assert.equal(UserSchemaModel.schema.path('passwordHash').options.select, false);
  assert.equal(UserSchemaModel.schema.path('passwordLookup').options.select, false);
  assert.equal(UserSchemaModel.schema.path('pinHash').options.select, false);
  assert.equal(UserSchemaModel.schema.path('pinLookup').options.unique, undefined);
  assert.equal(UserSchemaModel.schema.path('email'), undefined);
  await assert.rejects(
    new UserSchemaModel({ passwordHash: 'hash' }).validate(),
    { name: 'ValidationError' }
  );
});

test('registers a user with a password hash and returns a profile without the hash', async () => {
  const response = await fetch(`${baseUrl}/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: 'a secure password', name: 'Person' }),
  });
  const data = await response.json();
  const savedUser = users.get('000000000000000000000001');

  assert.equal(response.status, 201);
  assert.equal(data.user.name, 'Person');
  assert.equal(Object.hasOwn(data.user, 'email'), false);
  assert.equal(Object.hasOwn(data.user, 'passwordHash'), false);
  assert.notEqual(savedUser.passwordHash, 'a secure password');
  assert.equal(await bcrypt.compare('a secure password', savedUser.passwordHash), true);
  assert.equal(typeof savedUser.passwordLookup, 'string');
  assert.equal(typeof data.token, 'string');
});

test('rejects invalid registration input and invalid login credentials', async () => {
  const invalidRegistration = await fetch(`${baseUrl}/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: 'short' }),
  });
  const invalidLogin = await fetch(`${baseUrl}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: 'incorrect password' }),
  });

  assert.equal(invalidRegistration.status, 400);
  assert.equal(invalidLogin.status, 401);
});

test('authenticates login and returns the profile from the bearer token', async () => {
  const login = await fetch(`${baseUrl}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: 'a secure password' }),
  });
  const session = await login.json();
  const profileResponse = await fetch(`${baseUrl}/me`, {
    headers: { Authorization: `Bearer ${session.token}` },
  });
  const profile = await profileResponse.json();
  const unauthenticated = await fetch(`${baseUrl}/me`);

  assert.equal(login.status, 200);
  assert.equal(profileResponse.status, 200);
  assert.deepEqual(profile.user, {
    id: '000000000000000000000001',
    name: 'Person',
    hasPin: false,
    balance: 5845,
    hasVault: false,
  });
  assert.equal(unauthenticated.status, 401);
});

test('returns the same headline balance on every read so a refresh never changes it', async () => {
  const login = await fetch(`${baseUrl}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: 'a secure password' }),
  });
  const session = await login.json();
  const auth = { Authorization: `Bearer ${session.token}` };

  const readBalance = async () => {
    const response = await fetch(`${baseUrl}/me`, { headers: auth });
    const body = await response.json();
    return body.user.balance;
  };

  const first = await readBalance();
  assert.equal(first, 5845);
  for (let attempt = 0; attempt < 5; attempt += 1) {
    assert.equal(await readBalance(), first);
  }
  assert.equal(session.user.balance, first);
});

test('stores the headline balance on the account so it survives signing out', async () => {
  const login = await fetch(`${baseUrl}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: 'a secure password' }),
  });
  const session = await login.json();

  const invalid = await fetch(`${baseUrl}/balance`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${session.token}` },
    body: JSON.stringify({ balance: -1 }),
  });
  assert.equal(invalid.status, 400);

  const saved = await fetch(`${baseUrl}/balance`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${session.token}` },
    body: JSON.stringify({ balance: 250 }),
  });
  const body = await saved.json();
  assert.equal(saved.status, 200);
  assert.equal(body.user.balance, 250);

  // A fresh sign-in must read the stored amount back rather than resetting it.
  const secondLogin = await fetch(`${baseUrl}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: 'a secure password' }),
  });
  const secondSession = await secondLogin.json();
  assert.equal(secondSession.user.balance, 250);

  const profileResponse = await fetch(`${baseUrl}/me`, {
    headers: { Authorization: `Bearer ${secondSession.token}` },
  });
  const profile = await profileResponse.json();
  assert.equal(profile.user.balance, 250);

  const unauthenticated = await fetch(`${baseUrl}/balance`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ balance: 250 }),
  });
  assert.equal(unauthenticated.status, 401);
});

test('stores a six-digit code and signs in with it instead of the password', async () => {
  const login = await fetch(`${baseUrl}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: 'a secure password' }),
  });
  const session = await login.json();

  const rejected = await fetch(`${baseUrl}/pin`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${session.token}` },
    body: JSON.stringify({ pin: '12345' }),
  });
  assert.equal(rejected.status, 400);

  const saved = await fetch(`${baseUrl}/pin`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${session.token}` },
    body: JSON.stringify({ pin: '123456' }),
  });
  const savedBody = await saved.json();
  assert.equal(saved.status, 200);
  assert.equal(savedBody.user.hasPin, true);
  assert.notEqual(users.get('000000000000000000000001').pinHash, '123456');

  const pinLogin = await fetch(`${baseUrl}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ pin: '123456' }),
  });
  const pinSession = await pinLogin.json();
  assert.equal(pinLogin.status, 200);
  assert.equal(pinSession.user.hasPin, true);

  const wrongPin = await fetch(`${baseUrl}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ pin: '654321' }),
  });
  assert.equal(wrongPin.status, 401);

  const profileResponse = await fetch(`${baseUrl}/me`, {
    headers: { Authorization: `Bearer ${pinSession.token}` },
  });
  const profile = await profileResponse.json();
  assert.equal(profile.user.hasPin, true);
});

test('allows different accounts to share a code and scopes sign-in to the account id', async () => {
  const register = async (password) => {
    const response = await fetch(`${baseUrl}/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password }),
    });
    return response.json();
  };

  const first = await register('first wallet password');
  const second = await register('second wallet password');
  assert.notEqual(first.user.id, second.user.id);

  const claim = (token, pin) => fetch(`${baseUrl}/pin`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ pin }),
  });

  assert.equal((await claim(first.token, '111222')).status, 200);

  const sharedCode = await claim(second.token, '111222');
  assert.equal(sharedCode.status, 200);

  const login = await fetch(`${baseUrl}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ pin: '111222', accountId: second.user.id }),
  });
  assert.equal(login.status, 200);
  assert.equal((await login.json()).user.id, second.user.id);

  const ambiguousLegacyLogin = await fetch(`${baseUrl}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ pin: '111222' }),
  });
  assert.equal(ambiguousLegacyLogin.status, 409);
});

test('asks for the password when a legacy code is shared by two accounts', async () => {
  const register = async (password) => {
    const response = await fetch(`${baseUrl}/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password }),
    });
    return response.json();
  };

  const first = await register('legacy first password');
  const second = await register('legacy second password');

  // Simulates legacy PIN-only sign-in when the code is shared by two accounts.
  const shared = credentialLookup('test-secret-with-more-than-thirty-two-characters', 'pin', '999888');
  users.get(first.user.id).pinLookup = shared;
  users.get(first.user.id).pinHash = await bcrypt.hash('999888', 4);
  users.get(second.user.id).pinLookup = shared;
  users.get(second.user.id).pinHash = await bcrypt.hash('999888', 4);

  const ambiguous = await fetch(`${baseUrl}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ pin: '999888' }),
  });
  assert.equal(ambiguous.status, 409);
  assert.match((await ambiguous.json()).error, /wallet password/i);

  const byPassword = await fetch(`${baseUrl}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: 'legacy second password' }),
  });
  assert.equal(byPassword.status, 200);
  assert.equal((await byPassword.json()).user.id, second.user.id);
});

test('grows the headline balance by a random amount of at most 200 every 24 hours', async () => {
  const {
    balanceAt,
    BALANCE_BASE_AMOUNT,
    BALANCE_DAILY_STEP,
    BALANCE_RAMP_DAYS,
  } = require('../src/portfolioBalance');
  const startedAt = new Date('2026-01-01T00:00:00.000Z');
  const user = { _id: '1', balanceBase: BALANCE_BASE_AMOUNT, balanceUpdatedAt: startedAt };

  const at = (iso) => balanceAt(user, new Date(iso).getTime());

  assert.equal(at('2026-01-01T00:00:00.000Z'), BALANCE_BASE_AMOUNT);
  assert.equal(at('2026-01-01T23:59:59.000Z'), BALANCE_BASE_AMOUNT);

  // Every 24 hours adds something, but never more than the daily ceiling.
  let previous = BALANCE_BASE_AMOUNT;
  for (let day = 1; day <= BALANCE_RAMP_DAYS + 10; day += 1) {
    const current = at(new Date(startedAt.getTime() + day * 24 * 60 * 60 * 1000).toISOString());
    const increase = current - previous;
    assert.ok(increase > 0, `day ${day} should grow the balance`);
    assert.ok(increase <= BALANCE_DAILY_STEP, `day ${day} grew by ${increase}`);
    previous = current;
  }

  // Once the ramp is over the balance grows by the full ceiling every day.
  const rampEnd = at(new Date(startedAt.getTime() + BALANCE_RAMP_DAYS * 24 * 60 * 60 * 1000).toISOString());
  const nextDay = at(new Date(startedAt.getTime() + (BALANCE_RAMP_DAYS + 1) * 24 * 60 * 60 * 1000).toISOString());
  assert.equal(nextDay - rampEnd, BALANCE_DAILY_STEP);
});

test('keeps the headline balance identical when the app is refreshed', async () => {
  const { balanceAt, BALANCE_BASE_AMOUNT } = require('../src/portfolioBalance');
  const startedAt = new Date('2026-01-01T00:00:00.000Z');
  const user = { _id: '1', balanceBase: BALANCE_BASE_AMOUNT, balanceUpdatedAt: startedAt };
  const now = new Date('2026-01-05T12:00:00.000Z').getTime();

  const first = balanceAt(user, now);
  for (let attempt = 0; attempt < 25; attempt += 1) {
    assert.equal(balanceAt(user, now + attempt * 1000), first);
  }

  // A different account gets its own growth, so the amount is not shared.
  const other = { _id: '2', balanceBase: BALANCE_BASE_AMOUNT, balanceUpdatedAt: startedAt };
  assert.notEqual(balanceAt(other, now), first);
});

test('stores the encrypted vault so the wallet opens on another device', async () => {
  const login = await fetch(`${baseUrl}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: 'a secure password' }),
  });
  const session = await login.json();
  const auth = { 'Content-Type': 'application/json', Authorization: `Bearer ${session.token}` };

  const saved = await fetch(`${baseUrl}/vault`, {
    method: 'POST',
    headers: auth,
    body: JSON.stringify({ vault: '{"crypto":{"cipher":"aes-128-ctr"}}', addresses: { ethereum: '0xabc' } }),
  });
  const savedBody = await saved.json();
  assert.equal(saved.status, 200);
  assert.equal(savedBody.user.hasVault, true);

  const fetched = await fetch(`${baseUrl}/vault`, { headers: auth });
  const fetchedBody = await fetched.json();
  assert.equal(fetched.status, 200);
  assert.equal(fetchedBody.vault, '{"crypto":{"cipher":"aes-128-ctr"}}');
  assert.deepEqual(fetchedBody.addresses, { ethereum: '0xabc' });

  const anonymous = await fetch(`${baseUrl}/vault`);
  assert.equal(anonymous.status, 401);
});
