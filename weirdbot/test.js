'use strict';
const assert = require('assert');
const lib = require('./lib');
// 2026-11-29 05:00 UTC = 14:00 KST
const now = Date.UTC(2026, 10, 29, 5, 0);
assert.deepStrictEqual(lib.parseTime('21:30'), { hour: 21, minute: 30 });
assert.strictEqual(lib.parseTime('25:00'), null);
// 21:30 KST = 12:30 UTC same day (still ahead)
assert.strictEqual(new Date(lib.nextOccurrenceUtc(21, 30, 9, now)).toISOString(), '2026-11-29T12:30:00.000Z');
// 09:00 KST already passed today -> tomorrow 00:00 UTC
assert.strictEqual(new Date(lib.nextOccurrenceUtc(9, 0, 9, now)).toISOString(), '2026-11-30T00:00:00.000Z');
// first reminder is 6..7 days away
const d = (lib.firstReminder(21, 30, 9, now) - now) / lib.DAY_MS;
assert.ok(d > 6 && d <= 7, `first reminder in ${d} days`);
assert.ok(lib.advanceWeekly(now - 10 * lib.DAY_MS, now) > now);
assert.strictEqual(lib.bold('Crypto'), '𝗖𝗥𝗬𝗣𝗧𝗢');
assert.deepStrictEqual(lib.parseForumIds('crypto:1575839698390089819, bad:x'), { crypto: '1575839698390089819' });
console.log('all tests passed');
