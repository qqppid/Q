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
assert.ok(lib.isCveId('cve-2024-3094') && !lib.isCveId('CVE-24-1'));
assert.strictEqual(lib.rot13('Hello'), 'Uryyb');
assert.strictEqual(lib.transform('encode', 'base64', 'hi'), 'aGk=');
assert.strictEqual(lib.transform('decode', 'base64', 'aGk='), 'hi');
assert.strictEqual(lib.transform('encode', 'hex', 'hi'), '6869');
assert.strictEqual(lib.transform('decode', 'hex', '68 69'), 'hi');
assert.throws(() => lib.transform('decode', 'hex', 'zz'));
assert.strictEqual(lib.transform('encode', 'url', 'a b'), 'a%20b');
const nvd = { vulnerabilities: [{ cve: { id: 'CVE-2024-3094', published: '2024-03-29T17:15:21.150', lastModified: '2025-01-01T00:00:00', vulnStatus: 'Analyzed',
  descriptions: [{ lang: 'en', value: 'xz issue' }], weaknesses: [{ description: [{ value: 'CWE-506' }] }],
  metrics: { cvssMetricV31: [{ cvssData: { baseScore: 10, baseSeverity: 'CRITICAL', vectorString: 'CVSS:3.1/AV:N' } }] } } }] };
const p = lib.parseNvd(nvd);
assert.deepStrictEqual([p.id, p.score, p.severity, p.cwe], ['CVE-2024-3094', 10, 'CRITICAL', 'CWE-506']);
assert.strictEqual(lib.parseNvd({ vulnerabilities: [] }), null);
const c = new lib.SlidingCounter(10_000);
assert.strictEqual(c.hit('a', 0), 1); assert.strictEqual(c.hit('a', 5_000), 2); assert.strictEqual(c.hit('a', 9_000), 3);
assert.strictEqual(c.hit('a', 16_000), 2); // first two fell out of the window
assert.strictEqual(c.hit('b', 0), 1);
c.prune(100_000); assert.strictEqual(c.map.size, 0);
assert.strictEqual(lib.NUKE_ACTIONS.channelDelete, 12);
assert.strictEqual(lib.ticketSlug('Hello World!!'), 'hello-world');
assert.strictEqual(lib.ticketSlug('한글'), 'user');
console.log('all tests passed');
