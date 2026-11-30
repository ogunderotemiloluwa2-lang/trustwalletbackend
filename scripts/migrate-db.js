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
  let indexError = null;
  try {
    await model.syncIndexes();
  } catch (error) {
    // A unique index cannot be built while the data still violates it. The
    // report below explains what has to be fixed, so the failure is recorded
    // instead of aborting the whole migration.
    indexError = error;
  }
  const after = indexNames(await model.collection.indexes());

  const dropped = before.filter((name) => !after.includes(name));
  const created = after.filter((name) => !before.includes(name));

  console.log(`\n${model.collection.name}`);
  console.log(`  before : ${before.join(', ') || '(none)'}`);
  console.log(`  after  : ${after.join(', ') || '(none)'}`);
  console.log(`  dropped: ${dropped.join(', ') || '(none)'}`);
  console.log(`  created: ${created.join(', ') || '(none)'}`);
  if (indexError) console.log(`  error  : ${indexError.message}`);

  return { dropped, created, indexError };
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

  // The six-digit code is unique, so accounts that already share one have to be
  // resolved before the unique index can be created. They are reported rather
  // than changed: only the owner knows which account should keep the code.
  const duplicates = await User.aggregate([
    { $match: { pinLookup: { $type: 'string' } } },
    { $group: { _id: '$pinLookup', ids: { $push: '$_id' }, count: { $sum: 1 } } },
    { $match: { count: { $gt: 1 } } },
  ]);
  if (duplicates.length > 0) {
    console.log(`\n${duplicates.length} six-digit code(s) are shared by more than one account:`);
    for (const duplicate of duplicates) {
      console.log(`  ${duplicate.ids.map(String).join(', ')}`);
    }
    console.log(
      'Those accounts must sign in with their wallet password and choose a new code.\n' +
      'Until then the unique index on pinLookup cannot be created.'
    );
  }

  const failed = results.filter((result) => result.indexError);
  if (failed.length > 0) {
    console.log(`\n${failed.length} model(s) still have an index that could not be created.`);
    process.exitCode = 1;
  }

  await mongoose.disconnect();
};

main().catch(async (error) => {
  console.error('\nMigration failed:', error.message);
  await mongoose.disconnect().catch(() => {});
  process.exit(1);
});
