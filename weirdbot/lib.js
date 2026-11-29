'use strict';

const DAY_MS = 24 * 60 * 60 * 1000;

// "HH:MM" (24h) -> { hour, minute } or null
function parseTime(text) {
  const m = /^([01]?\d|2[0-3]):([0-5]\d)$/.exec(String(text).trim());
  return m ? { hour: Number(m[1]), minute: Number(m[2]) } : null;
}

// Next occurrence (UTC ms, strictly after `now`) of hour:minute in a fixed UTC offset.
function nextOccurrenceUtc(hour, minute, offsetHours, now = Date.now()) {
  const local = new Date(now + offsetHours * 3600_000);
  let t = Date.UTC(local.getUTCFullYear(), local.getUTCMonth(), local.getUTCDate(), hour, minute) - offsetHours * 3600_000;
  while (t <= now) t += DAY_MS;
  return t;
}

// First reminder: the HH:MM slot 6..7 days from now (a little early is safer than late).
function firstReminder(hour, minute, offsetHours, now = Date.now()) {
  return nextOccurrenceUtc(hour, minute, offsetHours, now) + 6 * DAY_MS;
}

// Advance a reminder by whole weeks until it is in the future.
function advanceWeekly(nextAt, now = Date.now()) {
  let t = nextAt;
  while (t <= now) t += 7 * DAY_MS;
  return t;
}

function bold(text) {
  return [...String(text).toUpperCase()]
    .map((c) => (c >= 'A' && c <= 'Z' ? String.fromCodePoint(0x1d5d4 + c.charCodeAt(0) - 65) : c))
    .join('');
}

function parseForumIds(text) {
  const out = {};
  for (const part of String(text || '').split(',')) {
    const [k, v] = part.split(':').map((s) => s.trim());
    if (k && /^\d{5,25}$/.test(v || '')) out[k.toLowerCase()] = v;
  }
  return out;
}

module.exports = { DAY_MS, parseTime, nextOccurrenceUtc, firstReminder, advanceWeekly, bold, parseForumIds };
