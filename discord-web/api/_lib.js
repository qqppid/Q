import crypto from 'node:crypto';

const MAX_AGE = 12 * 3600;

export function safeEq(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

function sign(value) {
  return crypto.createHmac('sha256', process.env.SESSION_SECRET || '').update(value).digest('base64url');
}

export function makeSession() {
  const exp = Math.floor(Date.now() / 1000) + MAX_AGE;
  return `${exp}.${sign(String(exp))}`;
}

export function validSession(token) {
  if (!process.env.SESSION_SECRET || !token) return false;
  const [exp, sig] = String(token).split('.');
  if (!exp || !sig) return false;
  if (Number(exp) < Date.now() / 1000) return false;
  return safeEq(sig, sign(exp));
}

export function getCookie(req, name) {
  for (const part of (req.headers.cookie || '').split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return v.join('=');
  }
  return '';
}

export function requireOwner(req, res) {
  if (validSession(getCookie(req, 'qweb'))) return true;
  res.status(401).json({ error: 'login required' });
  return false;
}

export function guildId() {
  return process.env.GUILD_ID || '';
}

export async function discord(path, init = {}) {
  const r = await fetch(`https://discord.com/api/v10${path}`, {
    ...init,
    headers: {
      Authorization: `Bot ${process.env.DISCORD_TOKEN || ''}`,
      'Content-Type': 'application/json',
      ...(init.headers || {}),
    },
  });
  const body = await r.json().catch(() => null);
  return { ok: r.ok, status: r.status, body };
}

// Returns the channel object only if it belongs to our guild.
export async function channelInGuild(id) {
  if (!/^\d{5,25}$/.test(id)) return null;
  const r = await discord(`/channels/${id}`);
  if (!r.ok || r.body?.guild_id !== guildId()) return null;
  return r.body;
}
