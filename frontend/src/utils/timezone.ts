/**
 * utils/timezone.ts
 * =================
 * Centralised IST (Asia/Kolkata, UTC+05:30) date/time utilities.
 *
 * All timestamps from the API are UTC ISO-8601 strings (e.g. "2026-11-29T10:34:42Z").
 * These helpers convert them to IST for display WITHOUT double-converting.
 *
 * Usage:
 *   import { toIST, formatIST, formatISTShort, formatISTTime } from '../utils/timezone';
 */

const IST_LOCALE  = 'en-IN';
const IST_TZ      = 'Asia/Kolkata';

/**
 * Convert any date value (ISO string, Date, or epoch ms) to a Date object
 * that represents the same instant in time.
 */
export function parseUTC(value: string | Date | number): Date {
  if (value instanceof Date) return value;
  if (typeof value === 'number') return new Date(value);
  // Ensure the ISO string is treated as UTC (append Z if missing)
  const str = String(value).trim();
  if (!str.endsWith('Z') && !str.includes('+') && !str.match(/T\d{2}:\d{2}:\d{2}\.\d+Z/)) {
    // If the string has no timezone indicator, treat it as UTC
    return new Date(str.endsWith('Z') ? str : str + 'Z');
  }
  return new Date(str);
}

/**
 * Full IST datetime string.
 * Example: "29 Nov 2026, 16:04:42 IST"
 */
export function formatIST(value: string | Date | number): string {
  const d = parseUTC(value);
  if (isNaN(d.getTime())) return 'Invalid date';
  return d.toLocaleString(IST_LOCALE, {
    timeZone: IST_TZ,
    day:    '2-digit',
    month:  'short',
    year:   'numeric',
    hour:   '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  }) + ' IST';
}

/**
 * Short IST datetime (no year).
 * Example: "Nov 29, 16:04:42 IST"
 */
export function formatISTShort(value: string | Date | number): string {
  const d = parseUTC(value);
  if (isNaN(d.getTime())) return 'Invalid date';
  return d.toLocaleString(IST_LOCALE, {
    timeZone: IST_TZ,
    month:  'short',
    day:    'numeric',
    hour:   '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  }) + ' IST';
}

/**
 * Time-only IST string.
 * Example: "16:04:42 IST"
 */
export function formatISTTime(value: string | Date | number): string {
  const d = parseUTC(value);
  if (isNaN(d.getTime())) return 'Invalid time';
  return d.toLocaleTimeString(IST_LOCALE, {
    timeZone: IST_TZ,
    hour:   '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  }) + ' IST';
}

/**
 * Date-only IST string.
 * Example: "29 Nov 2026"
 */
export function formatISTDate(value: string | Date | number): string {
  const d = parseUTC(value);
  if (isNaN(d.getTime())) return 'Invalid date';
  return d.toLocaleDateString(IST_LOCALE, {
    timeZone: IST_TZ,
    day:   '2-digit',
    month: 'short',
    year:  'numeric',
  });
}

/**
 * Relative time (e.g. "5 minutes ago") with IST-aware base.
 */
export function formatISTRelative(value: string | Date | number): string {
  const d = parseUTC(value);
  if (isNaN(d.getTime())) return 'Unknown';
  const now = Date.now();
  const diffMs = now - d.getTime();
  const diffSec = Math.floor(diffMs / 1000);
  if (diffSec < 60)   return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60)   return `${diffMin}m ago`;
  const diffHr  = Math.floor(diffMin / 60);
  if (diffHr  < 24)   return `${diffHr}h ago`;
  return formatISTDate(d);
}
