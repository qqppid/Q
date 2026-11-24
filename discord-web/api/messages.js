import { channelInGuild, discord, requireOwner } from './_lib.js';

export default async function handler(req, res) {
  if (!requireOwner(req, res)) return;
  const ch = await channelInGuild(String(req.query?.channel || ''));
  if (!ch) return res.status(404).json({ error: 'channel not found in server' });
  const r = await discord(`/channels/${ch.id}/messages?limit=50`);
  if (!r.ok || !Array.isArray(r.body)) return res.status(502).json({ error: 'discord error', status: r.status });
  res.json(
    r.body.reverse().map((m) => ({
      id: m.id,
      author: m.author?.global_name || m.author?.username || 'unknown',
      bot: !!m.author?.bot,
      content: m.content || '',
      ts: m.timestamp,
    })),
  );
}
