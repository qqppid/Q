import { discord, guildId, requireOwner } from './_lib.js';

export default async function handler(req, res) {
  if (!requireOwner(req, res)) return;
  const r = await discord(`/guilds/${guildId()}/channels`);
  if (!r.ok || !Array.isArray(r.body)) return res.status(502).json({ error: 'discord error', status: r.status });
  const list = r.body
    .filter((c) => c.type === 0 || c.type === 5) // text + announcement
    .sort((a, b) => a.position - b.position)
    .map((c) => ({ id: c.id, name: c.name }));
  res.json(list);
}
