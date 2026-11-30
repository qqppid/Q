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

function isCveId(s) { return /^CVE-\d{4}-\d{4,}$/i.test(String(s).trim()); }

// Pick the best CVSS block (v4.0 > v3.1 > v3.0 > v2) from an NVD 2.0 API response.
function parseNvd(json) {
  const v = json?.vulnerabilities?.[0]?.cve;
  if (!v) return null;
  const m = v.metrics || {};
  const pick = m.cvssMetricV40?.[0] ?? m.cvssMetricV31?.[0] ?? m.cvssMetricV30?.[0] ?? m.cvssMetricV2?.[0];
  const data = pick?.cvssData;
  return {
    id: v.id,
    published: v.published || null,
    modified: v.lastModified || null,
    status: v.vulnStatus || null,
    description: (v.descriptions || []).find((d) => d.lang === 'en')?.value || '',
    score: data?.baseScore ?? null,
    severity: data?.baseSeverity || pick?.baseSeverity || null,
    vector: data?.vectorString || null,
    cwe: v.weaknesses?.[0]?.description?.[0]?.value || null,
  };
}

function rot13(s) {
  return String(s).replace(/[a-z]/gi, (c) => {
    const b = c <= 'Z' ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - b + 13) % 26) + b);
  });
}

// kind: base64 | hex | url | rot13, mode: encode | decode. Throws on invalid input.
function transform(mode, kind, text) {
  const t = String(text);
  if (kind === 'rot13') return rot13(t);
  if (kind === 'base64') {
    if (mode === 'encode') return Buffer.from(t, 'utf8').toString('base64');
    if (!/^[A-Za-z0-9+/_-]*={0,2}$/.test(t.trim())) throw new Error('Invalid base64 input.');
    return Buffer.from(t.trim(), 'base64').toString('utf8');
  }
  if (kind === 'hex') {
    if (mode === 'encode') return Buffer.from(t, 'utf8').toString('hex');
    const h = t.replace(/\s+/g, '');
    if (!/^([0-9a-fA-F]{2})*$/.test(h)) throw new Error('Invalid hex input.');
    return Buffer.from(h, 'hex').toString('utf8');
  }
  if (kind === 'url') return mode === 'encode' ? encodeURIComponent(t) : decodeURIComponent(t);
  throw new Error('Unknown type.');
}

module.exports = { isCveId, parseNvd, rot13, transform, DAY_MS, parseTime, nextOccurrenceUtc, firstReminder, advanceWeekly, bold, parseForumIds };

// Sliding-window counter: hit(key, now) returns how many hits happened in the last windowMs.
class SlidingCounter {
  constructor(windowMs) { this.windowMs = windowMs; this.map = new Map(); }
  hit(key, now = Date.now()) {
    const arr = (this.map.get(key) || []).filter((t) => now - t < this.windowMs);
    arr.push(now);
    this.map.set(key, arr);
    return arr.length;
  }
  prune(now = Date.now()) {
    for (const [k, arr] of this.map) {
      const kept = arr.filter((t) => now - t < this.windowMs);
      if (kept.length) this.map.set(k, kept); else this.map.delete(k);
    }
  }
}

// Which audit-log action a destructive event corresponds to.
const NUKE_ACTIONS = { channelDelete: 12, roleDelete: 32, ban: 22, webhookCreate: 50 };

module.exports.SlidingCounter = SlidingCounter;
module.exports.NUKE_ACTIONS = NUKE_ACTIONS;

// Lowercase, ASCII-safe slug for ticket channel names.
function ticketSlug(name) {
  const s = String(name || 'user').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 30);
  return s || 'user';
}

module.exports.ticketSlug = ticketSlug;
