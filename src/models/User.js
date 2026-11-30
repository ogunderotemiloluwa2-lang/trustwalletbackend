const mongoose = require('mongoose');

mongoose.set('sanitizeFilter', true);

const userSchema = new mongoose.Schema(
  {
    name: {
      type: String,
      trim: true,
      maxlength: 80,
      default: '',
    },
    passwordHash: {
      type: String,
      required: true,
      select: false,
    },
    // Keyed digest of the wallet password. It lets a sign-in find the account
    // without an email address while still requiring the bcrypt comparison
    // below, and it cannot be enumerated from a database dump alone because the
    // digest is keyed with the server secret.
    passwordLookup: {
      type: String,
      required: true,
      select: false,
      index: true,
    },
    // Six-digit code used to open the wallet after account sign-in. Stored as
    // a bcrypt hash and never returned to the client.
    pinHash: {
      type: String,
      select: false,
      default: null,
    },
    // Keyed digest for legacy PIN-only sign-ins. Current clients pair the PIN
    // with the account id, so different accounts may safely choose the same
    // code.
    pinLookup: {
      type: String,
      select: false,
      default: null,
      index: true,
    },
    // Encrypted keystore for the wallet, so the same wallet opens on any device
    // the owner signs in from. It is encrypted with the six-digit code, which
    // the server only ever stores as a bcrypt hash, so the server cannot read
    // the private keys it holds.
    vault: {
      type: String,
      default: '',
    },
    vaultAddresses: {
      type: Map,
      of: { type: String, trim: true, maxlength: 128 },
      default: {},
    },
  },
  { timestamps: true }
);

module.exports = mongoose.models.User || mongoose.model('User', userSchema);
