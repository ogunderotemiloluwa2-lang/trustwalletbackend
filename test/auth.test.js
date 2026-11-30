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
    hasVault: false,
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
