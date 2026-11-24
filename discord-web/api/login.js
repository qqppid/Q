import { makeSession, safeEq } from './_lib.js';

export default function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).end();
  const expected = process.env.OWNER_PASSWORD || '';
  const given = String(req.body?.password || '');
  if (!expected || !safeEq(given, expected)) {
    return res.status(401).json({ error: 'wrong password' });
  }
  res.setHeader(
    'Set-Cookie',
    `qweb=${makeSession()}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${12 * 3600}`,
  );
  res.json({ ok: true });
}
