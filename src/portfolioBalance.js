/**
 * Headline portfolio balance helpers.
 *
 * The balance is a plain USD amount owned by the account. It lives on the user
 * document so it survives signing out, switching devices, and removing a
 * wallet from the device.
 *
 * The amount is not a fixed number: it starts at a base amount and grows once
 * every 24 hours. The daily increase is random but never larger than
 * BALANCE_DAILY_STEP, and it ramps up over the first BALANCE_RAMP_DAYS days
 * until it reaches that ceiling. Only the base and the moment it was set are
 * stored, and the random amount is derived from the account id and the day
 * number, so every device computes the same amount and refreshing the app
 * never changes the number on screen.
 */
const MAX_BALANCE = 1_000_000_000_000;

/** Amount the headline balance starts at, in USD. */
const BALANCE_BASE_AMOUNT = 5_845;

/** Largest amount the headline balance can grow by in 24 hours, in USD. */
const BALANCE_DAILY_STEP = 200;

/** Days it takes for the daily increase to climb to BALANCE_DAILY_STEP. */
const BALANCE_RAMP_DAYS = 30;

const DAY_MS = 24 * 60 * 60 * 1000;

/** FNV-1a hash of a string, used to turn an account id into a stable seed. */
const hashSeed = (value) => {
  let hash = 0x811c9dc5;
  for (let index = 0; index < value.length; index += 1) {
    hash ^= value.charCodeAt(index);
    hash = Math.imul(hash, 0x01000193);
  }
  return hash >>> 0;
};

/**
 * A stable pseudo-random fraction in [0, 1) for one account and one day. The
 * same pair always produces the same fraction, which is what keeps the balance
 * identical on every read.
 */
const randomFraction = (seed, dayIndex) => {
  let value = hashSeed(`${seed}#${dayIndex}`);
  value ^= value << 13;
  value >>>= 0;
  value ^= value >>> 17;
  value ^= value << 5;
  value >>>= 0;
  return value / 0x1_0000_0000;
};

/**
 * How much the balance grows on one day of the schedule. The ceiling climbs
 * from a small amount to BALANCE_DAILY_STEP over BALANCE_RAMP_DAYS days, and
 * the increase is a stable random amount between half the ceiling and the
 * ceiling. After the ramp the increase is always BALANCE_DAILY_STEP.
 */
const dailyIncrease = (seed, dayIndex) => {
  if (dayIndex >= BALANCE_RAMP_DAYS) return BALANCE_DAILY_STEP;
  const ceiling = Math.max(1, Math.round(BALANCE_DAILY_STEP * ((dayIndex + 1) / BALANCE_RAMP_DAYS)));
  const floor = Math.max(1, Math.round(ceiling / 2));
  return floor + Math.floor(randomFraction(seed, dayIndex) * (ceiling - floor + 1));
};

/** The seed that makes one account's growth unique but repeatable. */
const balanceSeed = (user) => String((user && (user._id ?? user.id)) ?? 'account');

/** Total growth for the first `elapsedDays` days of the schedule. */
const growthForDays = (seed, elapsedDays) => {
  const rampDays = Math.min(elapsedDays, BALANCE_RAMP_DAYS);
  let total = 0;
  for (let dayIndex = 0; dayIndex < rampDays; dayIndex += 1) {
    total += dailyIncrease(seed, dayIndex);
  }
  return total + Math.max(0, elapsedDays - BALANCE_RAMP_DAYS) * BALANCE_DAILY_STEP;
};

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
 * The headline balance for a user at a given moment: the base amount plus the
 * growth for every whole day since the base was set.
 *
 * A user with no base yet starts at the base amount now, so the first read
 * seeds the schedule instead of showing a stale zero.
 */
const balanceAt = (user, now = Date.now()) => {
  const base = Number.isFinite(user.balanceBase) ? user.balanceBase : BALANCE_BASE_AMOUNT;
  const startedAt = user.balanceUpdatedAt instanceof Date ? user.balanceUpdatedAt.getTime() : null;
  if (startedAt === null) return Math.min(base, MAX_BALANCE);
  const elapsedDays = Math.max(0, Math.floor((now - startedAt) / DAY_MS));
  return Math.min(base + growthForDays(balanceSeed(user), elapsedDays), MAX_BALANCE);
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
  BALANCE_RAMP_DAYS,
  MAX_BALANCE,
  balanceAt,
  ensureBalanceSchedule,
  parseBalance,
};
