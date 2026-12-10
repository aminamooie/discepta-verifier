/**
 * Strict timestamps for the key-validity check.
 *
 * Accepted forms (the RFC 3339 profile of ISO 8601):
 *   YYYY-MM-DD                                    midnight UTC
 *   YYYY-MM-DDTHH:MM[:SS[.fraction]](Z|+HH:MM|-HH:MM)
 *
 * A date-time without a zone is refused: it would mean local time, which differs from one
 * machine to the next. The fraction may have up to 9 digits. Every field is range-checked
 * against the calendar (no 30 February, no hour 24, no second 60).
 *
 * The result is nanoseconds since 1970-01-01T00:00:00Z as a bigint, so comparisons are exact
 * at every precision the text can carry.
 */

const TIMESTAMP =
  /^(\d{4})-(\d{2})-(\d{2})(?:[Tt](\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,9}))?)?(?:([Zz])|([+-])(\d{2}):(\d{2})))?$/;

function isLeapYear(year: number): boolean {
  return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
}

function daysInMonth(year: number, month: number): number {
  return [31, isLeapYear(year) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1];
}

/**
 * Parse a timestamp into nanoseconds since the Unix epoch, or null when the value is not a
 * string in one of the accepted forms.
 */
export function parseTimestamp(value: unknown): bigint | null {
  if (typeof value !== 'string') return null;
  const match = TIMESTAMP.exec(value);
  if (!match) return null;

  const [, y, mo, d, h, mi, s, fraction, , sign, oh, om] = match;
  const year = Number(y);
  const month = Number(mo);
  const day = Number(d);
  const hour = h === undefined ? 0 : Number(h);
  const minute = mi === undefined ? 0 : Number(mi);
  const second = s === undefined ? 0 : Number(s);
  const offsetHours = oh === undefined ? 0 : Number(oh);
  const offsetMinutes = om === undefined ? 0 : Number(om);

  if (month < 1 || month > 12) return null;
  if (day < 1 || day > daysInMonth(year, month)) return null;
  if (hour > 23 || minute > 59 || second > 59) return null;
  if (offsetHours > 23 || offsetMinutes > 59) return null;

  // setUTCFullYear, unlike Date.UTC, does not move years 0-99 into the 1900s.
  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day);
  date.setUTCHours(hour, minute, second, 0);
  const offsetMs = (sign === '-' ? -1 : 1) * (offsetHours * 60 + offsetMinutes) * 60_000;
  const epochMs = date.getTime() - offsetMs;

  const nanosWithinSecond = BigInt((fraction ?? '').padEnd(9, '0'));
  return BigInt(epochMs) * 1_000_000n + nanosWithinSecond;
}
