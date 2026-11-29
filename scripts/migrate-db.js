#!/usr/bin/env node
/**
 * Aligns the MongoDB indexes with the Mongoose schemas.
 *
 * The account schema used to be email-based. When accounts moved to credential
 * lookups the `email` field was removed from the schema, but the unique
 * `email_1` index stayed behind in MongoDB. Because the field no longer exists,
 * every new account is stored without an email, so all of them share the same
 * missing index key: only the first account can be inserted and every later
 * signup fails with a duplicate key error (E11000).
 *
 * `syncIndexes()` drops indexes that are not part of the schema and creates the
 * ones that are missing, which removes that stale index. It is idempotent, so
 * it is safe to run more than once.
 *
 * Usage:
 *   npm run migrate:db
 */

require('dotenv').config();

const mongoose = require('mongoose');
const User = require('../src/models/User');
const Wallet = require('../src/models/Wallet');

const indexNames = (indexes) => indexes.map((index) => index.name).sort();

const syncModel = async (model) => {
  const before = indexNames(await model.collection.indexes());
  await model.syncIndexes();
  const after = indexNames(await model.collection.indexes());

  const dropped = before.filter((name) => !after.includes(name));
  const created = after.filter((name) => !before.includes(name));

  console.log(`\n${model.collection.name}`);
  console.log(`  before : ${before.join(', ') || '(none)'}`);
  console.log(`  after  : ${after.join(', ') || '(none)'}`);
  console.log(`  dropped: ${dropped.join(', ') || '(none)'}`);
  console.log(`  created: ${created.join(', ') || '(none)'}`);

  return { dropped, created };
};

const main = async () => {
  const { MONGODB_URI } = process.env;
  if (!MONGODB_URI) {
    console.error('MONGODB_URI must be set before running the migration (see .env.example).');
    process.exit(1);
  }

  await mongoose.connect(MONGODB_URI, { serverSelectionTimeoutMS: 15000 });
  console.log(`Connected to ${mongoose.connection.host} (database: ${mongoose.connection.name}).`);

  const results = [];
  for (const model of [User, Wallet]) {
    results.push(await syncModel(model));
  }

  const dropped = results.flatMap((result) => result.dropped);
  console.log(
    dropped.length > 0
      ? `\nRemoved ${dropped.length} stale index(es): ${dropped.join(', ')}`
      : '\nNo stale indexes found; the schemas and the database already match.'
  );

  await mongoose.disconnect();
};

main().catch(async (error) => {
  console.error('\nMigration failed:', error.message);
  await mongoose.disconnect().catch(() => {});
  process.exit(1);
});
