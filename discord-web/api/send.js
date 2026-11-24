import { channelInGuild, discord, requireOwner } from './_lib.js';

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).end();
  if (!requireOwner(req, res)) return;
  const content = String(req.body?.content || '').trim();
  if (!content || content.length > 2000) return res.status(400).json({ error: 'bad content' });
  const ch = await channelInGuild(String(req.body?.channel || ''));
  if (!ch) return res.status(404).json({ error: 'channel not found in server' });
  const r = await discord(`/channels/${ch.id}/messages`, {
    method: 'POST',
    body: JSON.stringify({ content, allowed_mentions: { parse: [] } }),
  });
  if (!r.ok) return res.status(502).json({ error: 'discord error', status: r.status });
  res.json({ ok: true, id: r.body?.id });
}
