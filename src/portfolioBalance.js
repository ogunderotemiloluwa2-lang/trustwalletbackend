/**
 * Headline portfolio balance helpers.
 *
 * The balance is a plain USD amount owned by the account. It lives on the user
 * document so it survives signing out, switching devices, and removing a
 * wallet from the device.
 *
 * The amount is not a fixed number: it starts at a base amount and grows by a
 * fixed step every 24 hours. Only the base and the moment it was set are
 * stored, so every device derives the same amount and the amount keeps growing
 * while the app is closed.
 */
const MAX_BALANCE = 1_000_000_000_000;

/** Amount the headline balance starts at, in USD. */
const BALANCE_BASE_AMOUNT = 5_800;

/** Amount added to the headline balance every 24 hours, in USD. */
const BALANCE_DAILY_STEP = 200;

const DAY_MS = 24 * 60 * 60 * 1000;

/**
 * Normalises a balance sent by the client. Returns `null` for anything that is
 * not a finite, non-negative number so the route can reject it.
 */
const parseBalance = (value) => {
  const amount = typeof value === 'string' ? Number(value.trim()) : value;
  if (typeof amount !== 'number' || !Number.isFinite(amount) || amount < 0) return null;
  return Math.min(amount, MAX_BALANCE);
};

/**
 * The headline balance for a user at a given moment: the base amount plus one
 * step for every whole day since the base was set.
 *
 * A user with no base yet starts at the base amount now, so the first read
 * seeds the schedule instead of showing a stale zero.
 */
const balanceAt = (user, now = Date.now()) => {
  const base = Number.isFinite(user.balanceBase) ? user.balanceBase : BALANCE_BASE_AMOUNT;
  const startedAt = user.balanceUpdatedAt instanceof Date ? user.balanceUpdatedAt.getTime() : null;
  if (startedAt === null) return Math.min(base, MAX_BALANCE);
  const elapsedDays = Math.max(0, Math.floor((now - startedAt) / DAY_MS));
  return Math.min(base + elapsedDays * BALANCE_DAILY_STEP, MAX_BALANCE);
};

/**
 * Seeds the growth schedule on a user that does not have one yet. Returns true
 * when the document was changed and needs saving.
 */
const ensureBalanceSchedule = (user, now = Date.now()) => {
  if (Number.isFinite(user.balanceBase) && user.balanceUpdatedAt instanceof Date) return false;
  user.balanceBase = Number.isFinite(user.balanceBase) ? user.balanceBase : BALANCE_BASE_AMOUNT;
  user.balanceUpdatedAt = new Date(now);
  user.balance = user.balanceBase;
  return true;
};

module.exports = {
  BALANCE_BASE_AMOUNT,
  BALANCE_DAILY_STEP,
  MAX_BALANCE,
  balanceAt,
  ensureBalanceSchedule,
  parseBalance,
};
