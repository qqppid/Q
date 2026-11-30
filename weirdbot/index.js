'use strict';
const fs = require('fs');
const path = require('path');
const {
  Client, GatewayIntentBits, EmbedBuilder, ActionRowBuilder, StringSelectMenuBuilder,
  SlashCommandBuilder, PermissionFlagsBits, MessageFlags, ButtonBuilder, ButtonStyle, ChannelType,
} = require('discord.js');
const lib = require('./lib');

try { process.loadEnvFile(path.join(__dirname, '.env')); } catch { /* env comes from the host panel */ }

const env = (k, d = '') => (process.env[k] ?? d).trim();
const TOKEN = env('DISCORD_TOKEN');
const GUILD_ID = env('GUILD_ID');
const OWNER_ID = env('OWNER_ID');
const WELCOME_CHANNEL_ID = env('WELCOME_CHANNEL_ID');
const LOG_CHANNEL_ID = env('LOG_CHANNEL_ID');
const TICKET_CATEGORY_ID = env('TICKET_CATEGORY_ID');
const TICKET_STAFF_ROLE_ID = env('TICKET_STAFF_ROLE_ID');
const JOIN_CHANNEL_ID = env('JOIN_CHANNEL_ID') || WELCOME_CHANNEL_ID;
const LEAVE_CHANNEL_ID = env('LEAVE_CHANNEL_ID') || WELCOME_CHANNEL_ID;
const MEMBER_ROLE_ID = env('MEMBER_ROLE_ID');
const FORUMS = lib.parseForumIds(env('FORUM_IDS'));

if (!TOKEN || !GUILD_ID) { console.error('Missing DISCORD_TOKEN or GUILD_ID'); process.exit(1); }

// ---------- persistent state (roles + alarm) ----------
const DATA_DIR = path.join(__dirname, 'data');
const STATE_FILE = path.join(DATA_DIR, 'state.json');
let state = { roles: {}, alarm: null, tickets: {} };
try { state = { ...state, ...JSON.parse(fs.readFileSync(STATE_FILE, 'utf8')) }; } catch { /* first run */ }
function save() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(STATE_FILE, JSON.stringify(state, null, 2));
}

const TOPICS = [
  { key: 'crypto', label: 'Crypto', emoji: '🔐' },
  { key: 'forensic', label: 'Forensic', emoji: '🔎' },
  { key: 'misc', label: 'Misc', emoji: '🧩' },
  { key: 'osint', label: 'OSINT', emoji: '🌍' },
  { key: 'pwnable', label: 'Pwnable', emoji: '💥' },
  { key: 'reversing', label: 'Reversing', emoji: '⚙️' },
  { key: 'web', label: 'Web', emoji: '🕸️' },
].filter((t) => FORUMS[t.key]);

const client = new Client({ intents: [GatewayIntentBits.Guilds, GatewayIntentBits.GuildMembers, GatewayIntentBits.GuildModeration] });

// ---------- slash commands (all English) ----------
const commands = [
  new SlashCommandBuilder().setName('rolepanel')
    .setDescription('Post the topic role picker (creates roles and unlocks replies in the forums)')
    .setDefaultMemberPermissions(PermissionFlagsBits.ManageRoles),
  new SlashCommandBuilder().setName('alarm')
    .setDescription('Weirdhost renewal reminder (every 7 days)')
    .addSubcommand((s) => s.setName('set').setDescription('Set the reminder time')
      .addStringOption((o) => o.setName('time').setDescription('24h time, e.g. 21:30').setRequired(true))
      .addIntegerOption((o) => o.setName('utc_offset').setDescription('UTC offset in hours (default 9 = KST)').setMinValue(-12).setMaxValue(14)))
    .addSubcommand((s) => s.setName('status').setDescription('Show the next reminder'))
    .addSubcommand((s) => s.setName('done').setDescription('I renewed the server - restart the 7 day cycle'))
    .addSubcommand((s) => s.setName('off').setDescription('Turn the reminder off')),
  new SlashCommandBuilder().setName('cve').setDescription('Look up a CVE (NVD)')
    .addStringOption((o) => o.setName('id').setDescription('e.g. CVE-2024-3094').setRequired(true)),
  new SlashCommandBuilder().setName('ctf').setDescription('Upcoming CTF events (CTFtime)'),
  new SlashCommandBuilder().setName('hash').setDescription('Hash a text')
    .addStringOption((o) => o.setName('algorithm').setDescription('Algorithm').setRequired(true)
      .addChoices({ name: 'MD5', value: 'md5' }, { name: 'SHA-1', value: 'sha1' }, { name: 'SHA-256', value: 'sha256' }, { name: 'SHA-512', value: 'sha512' }))
    .addStringOption((o) => o.setName('text').setDescription('Text to hash').setRequired(true).setMaxLength(1000)),
  new SlashCommandBuilder().setName('encode').setDescription('Encode or decode text')
    .addStringOption((o) => o.setName('type').setDescription('Type').setRequired(true)
      .addChoices({ name: 'Base64', value: 'base64' }, { name: 'Hex', value: 'hex' }, { name: 'URL', value: 'url' }, { name: 'ROT13', value: 'rot13' }))
    .addStringOption((o) => o.setName('mode').setDescription('Mode').setRequired(true)
      .addChoices({ name: 'Encode', value: 'encode' }, { name: 'Decode', value: 'decode' }))
    .addStringOption((o) => o.setName('text').setDescription('Text').setRequired(true).setMaxLength(1000)),
  new SlashCommandBuilder().setName('ping').setDescription('Check that the bot is alive'),
  new SlashCommandBuilder().setName('ticket').setDescription('Ticket panel')
    .addSubcommand((sc) => sc.setName('panel').setDescription('Post the ticket panel in this channel'))
    .addSubcommand((sc) => sc.setName('close').setDescription('Close this ticket channel')),
].map((c) => c.toJSON());

const isOwner = (i) => (OWNER_ID ? i.user.id === OWNER_ID : i.memberPermissions?.has(PermissionFlagsBits.ManageGuild));
const ephemeral = { flags: MessageFlags.Ephemeral };
const ts = (ms) => `<t:${Math.floor(ms / 1000)}:F> (<t:${Math.floor(ms / 1000)}:R>)`;

// ---------- ready ----------
client.once('ready', async () => {
  console.log(`[ready] ${client.user.tag}`);
  const guild = await client.guilds.fetch(GUILD_ID);
  await guild.commands.set(commands);
  setInterval(tickAlarm, 30_000);
  tickAlarm();
});

// ---------- 1) welcome / goodbye ----------
async function post(channelId, embed) {
  if (!channelId) return;
  const ch = await client.channels.fetch(channelId).catch(() => null);
  if (ch?.isTextBased()) await ch.send({ embeds: [embed], allowedMentions: { parse: [] } }).catch((e) => console.error('[post]', e.message));
}

client.on('guildMemberAdd', async (member) => {
  if (member.user.bot || member.guild.id !== GUILD_ID) return;
  if (MEMBER_ROLE_ID) await member.roles.add(MEMBER_ROLE_ID, 'Auto member role').catch((e) => console.error('[member role]', e.message));
  await post(JOIN_CHANNEL_ID, new EmbedBuilder().setColor(0x2ecc71).setTitle('Welcome')
    .setDescription(`Welcome <@${member.id}>!\nID: \`${member.id}\``)
    .setThumbnail(member.user.displayAvatarURL({ size: 256 })).setTimestamp());
});

client.on('guildMemberRemove', async (member) => {
  if (member.user?.bot || member.guild.id !== GUILD_ID) return;
  await post(LEAVE_CHANNEL_ID, new EmbedBuilder().setColor(0xe74c3c).setTitle('Goodbye')
    .setDescription(`Goodbye **${member.user.username}**\nID: \`${member.id}\``)
    .setThumbnail(member.user.displayAvatarURL({ size: 256 })).setTimestamp());
});

// ---------- 2) topic role picker ----------
// Each topic gets a role. The role may read and REPLY in its forum, but cannot create posts.
async function setupRoles(guild) {
  for (const t of TOPICS) {
    let role = state.roles[t.key] && guild.roles.cache.get(state.roles[t.key]);
    if (!role) role = guild.roles.cache.find((r) => r.name === lib.bold(t.label));
    if (!role) role = await guild.roles.create({ name: lib.bold(t.label), mentionable: false, reason: 'Topic role' });
    state.roles[t.key] = role.id;
    const forum = await guild.channels.fetch(FORUMS[t.key]);
    await forum.permissionOverwrites.edit(role, {
      ViewChannel: true, ReadMessageHistory: true, SendMessagesInThreads: true, AddReactions: true,
    }, { reason: 'Topic role may reply in its forum' });
  }
  save();
}

function panel() {
  const embed = new EmbedBuilder().setColor(0x5865f2).setTitle('Pick your topics')
    .setDescription('Choose the topics you are interested in.\nEach topic role lets you **reply to posts** in its forum.\nYou can change your choice any time.');
  const menu = new StringSelectMenuBuilder().setCustomId('topic_roles').setPlaceholder('Select topics')
    .setMinValues(0).setMaxValues(TOPICS.length)
    .addOptions(TOPICS.map((t) => ({ label: t.label, value: t.key, emoji: t.emoji })));
  return { embeds: [embed], components: [new ActionRowBuilder().addComponents(menu)] };
}

// ---------- 3) alarm ----------
async function sendReminder() {
  const a = state.alarm;
  const embed = new EmbedBuilder().setColor(0xf1c40f).setTitle('⏰ Weirdhost renewal reminder')
    .setDescription('Your Weirdhost server must be **renewed every 7 days**.\nPlease extend it now so the bot does not go offline.\n\nAfter renewing, run `/alarm done`.');
  const ch = await client.channels.fetch(a.channelId).catch(() => null);
  const payload = { content: `<@${a.userId}>`, embeds: [embed], allowedMentions: { users: [a.userId] } };
  if (ch?.isTextBased()) { await ch.send(payload).catch((e) => console.error('[alarm]', e.message)); return; }
  const user = await client.users.fetch(a.userId).catch(() => null);
  await user?.send({ embeds: [embed] }).catch(() => {});
}

async function tickAlarm() {
  const a = state.alarm;
  if (!a || Date.now() < a.nextAt) return;
  await sendReminder();
  a.nextAt = lib.advanceWeekly(a.nextAt + lib.DAY_MS * 7); // next week's slot
  save();
}


// ---------- utility commands (cve / ctf / hash / encode / ping) ----------
const cooldown = new Map();
const trunc = (s, n) => (String(s).length > n ? `${String(s).slice(0, n - 1)}…` : String(s));
const SEV_COLOR = { CRITICAL: 0xe74c3c, HIGH: 0xe67e22, MEDIUM: 0xf1c40f, LOW: 0x2ecc71 };

async function getJson(url) {
  const r = await fetch(url, { headers: { 'User-Agent': 'weirdbot/1.0 (discord bot)' }, signal: AbortSignal.timeout(8000) });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return r.json();
}

async function handleUtility(i) {
  const name = i.commandName;
  if (!['cve', 'ctf', 'hash', 'encode', 'ping'].includes(name)) return false;
  const last = cooldown.get(i.user.id) || 0;
  if (Date.now() - last < 3000) { await i.reply({ content: 'Slow down a little (3 second cooldown).', ...ephemeral }); return true; }
  cooldown.set(i.user.id, Date.now());

  if (name === 'ping') { await i.reply({ content: `Pong! ${Math.round(client.ws.ping)}ms`, ...ephemeral }); return true; }

  if (name === 'hash') {
    const out = require('crypto').createHash(i.options.getString('algorithm', true)).update(i.options.getString('text', true)).digest('hex');
    await i.reply({ content: `\`${out}\``, ...ephemeral });
    return true;
  }

  if (name === 'encode') {
    try {
      const out = lib.transform(i.options.getString('mode', true), i.options.getString('type', true), i.options.getString('text', true));
      await i.reply({ content: '```\n' + trunc(out.replace(/```/g, "'''"), 1800) + '\n```', ...ephemeral });
    } catch (e) { await i.reply({ content: e.message || 'Could not convert that text.', ...ephemeral }); }
    return true;
  }

  await i.deferReply();
  try {
    if (name === 'cve') {
      const id = i.options.getString('id', true).trim().toUpperCase();
      if (!lib.isCveId(id)) { await i.editReply('Invalid CVE id. Example: `CVE-2024-3094`.'); return true; }
      const c = lib.parseNvd(await getJson(`https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(id)}`));
      if (!c) { await i.editReply(`No NVD record found for **${id}**.`); return true; }
      const sev = (c.severity || '').toUpperCase();
      const embed = new EmbedBuilder().setColor(SEV_COLOR[sev] ?? 0x95a5a6).setTitle(c.id).setURL(`https://nvd.nist.gov/vuln/detail/${c.id}`)
        .setDescription(trunc(c.description || 'No description.', 900))
        .addFields(
          { name: 'CVSS', value: c.score != null ? `${c.score} (${sev || 'n/a'})` : 'n/a', inline: true },
          { name: 'Status', value: c.status || 'n/a', inline: true },
          { name: 'CWE', value: c.cwe || 'n/a', inline: true },
          { name: 'Published', value: c.published ? c.published.slice(0, 10) : 'n/a', inline: true },
          { name: 'Modified', value: c.modified ? c.modified.slice(0, 10) : 'n/a', inline: true },
          ...(c.vector ? [{ name: 'Vector', value: `\`${trunc(c.vector, 120)}\`` }] : []),
        ).setFooter({ text: 'Source: NVD · verify with the vendor advisory' });
      await i.editReply({ embeds: [embed] });
      return true;
    }
    const now = Math.floor(Date.now() / 1000);
    const ev = await getJson(`https://ctftime.org/api/v1/events/?limit=6&start=${now}&finish=${now + 60 * 24 * 3600}`);
    if (!Array.isArray(ev) || !ev.length) { await i.editReply('No upcoming CTF events found.'); return true; }
    const embed = new EmbedBuilder().setColor(0x2e6e).setTitle('Upcoming CTFs').setFooter({ text: 'Source: CTFtime' })
      .setDescription(ev.slice(0, 6).map((e) => {
        const s = Math.floor(new Date(e.start).getTime() / 1000);
        return `**[${trunc(e.title, 60)}](${e.ctftime_url})**\n${e.format || 'n/a'} · weight ${e.weight ?? 'n/a'} · <t:${s}:f> (<t:${s}:R>)`;
      }).join('\n\n'));
    await i.editReply({ embeds: [embed] });
  } catch (e) {
    console.error('[utility]', e.message);
    await i.editReply('The lookup failed. Please try again later.').catch(() => {});
  }
  return true;
}


// ---------- 4) anti-nuke (mass channel/role deletion, mass bans, webhook spam) ----------
const AN_ENABLED = env('ANTINUKE_ENABLED', '0') === '1';
const AN_LIMIT = Math.max(2, Number(env('ANTINUKE_LIMIT', '3')));
const AN_WINDOW_MS = Math.max(1, Number(env('ANTINUKE_WINDOW_SEC', '10'))) * 1000;
const AN_ACTION = env('ANTINUKE_ACTION', 'ban'); // ban | kick | log
const AN_WHITELIST = new Set([OWNER_ID, env('ANTINUKE_WHITELIST_IDS')].join(',').split(',').filter(Boolean));
const anCounter = new lib.SlidingCounter(AN_WINDOW_MS);
const handledNuke = new Set(); // audit entry ids already acted on

async function antiNukeLog(guild, embed) {
  const id = LOG_CHANNEL_ID || WELCOME_CHANNEL_ID;
  const ch = id ? await client.channels.fetch(id).catch(() => null) : null;
  if (ch?.isTextBased()) await ch.send({ embeds: [embed], allowedMentions: { parse: [] } }).catch(() => {});
}

async function antiNuke(guild, kind) {
  if (!AN_ENABLED || guild.id !== GUILD_ID) return;
  const actionType = lib.NUKE_ACTIONS[kind];
  const logs = await guild.fetchAuditLogs({ type: actionType, limit: 1 }).catch(() => null);
  const entry = logs?.entries.first();
  if (!entry || handledNuke.has(entry.id) || Date.now() - entry.createdTimestamp > 15_000) return;
  handledNuke.add(entry.id);
  if (handledNuke.size > 5000) handledNuke.clear();

  const executor = entry.executor;
  if (!executor || executor.id === client.user.id || executor.id === guild.ownerId || AN_WHITELIST.has(executor.id)) return;

  const count = anCounter.hit(`${executor.id}:${kind}`);
  if (count < AN_LIMIT) return;

  let result = 'Logged only.';
  if (AN_ACTION !== 'log') {
    const member = await guild.members.fetch(executor.id).catch(() => null);
    if (member && member.bannable && AN_ACTION === 'ban') {
      await guild.members.ban(member.id, { deleteMessageSeconds: 0, reason: `Anti-nuke: ${count} ${kind} in ${AN_WINDOW_MS / 1000}s` }).then(() => { result = 'Banned.'; }).catch((e) => { result = `Ban failed: ${e.message}`; });
    } else if (member && member.kickable && AN_ACTION === 'kick') {
      await member.kick(`Anti-nuke: ${count} ${kind} in ${AN_WINDOW_MS / 1000}s`).then(() => { result = 'Kicked.'; }).catch((e) => { result = `Kick failed: ${e.message}`; });
    } else {
      result = 'Not actionable (role is higher than the bot, or not in server). Staff must review.';
    }
  }
  await antiNukeLog(guild, new EmbedBuilder().setColor(0xe74c3c).setTitle('Anti-nuke triggered')
    .addFields(
      { name: 'Executor', value: `${executor.tag ?? executor.username} (\`${executor.id}\`)`, inline: true },
      { name: 'Event', value: kind, inline: true },
      { name: 'Count', value: `${count} in ${AN_WINDOW_MS / 1000}s (limit ${AN_LIMIT})`, inline: true },
      { name: 'Action', value: result }).setTimestamp());
}

client.on('channelDelete', (c) => { if (c.guild) antiNuke(c.guild, 'channelDelete').catch((e) => console.error('[antinuke]', e.message)); });
client.on('roleDelete', (r) => antiNuke(r.guild, 'roleDelete').catch((e) => console.error('[antinuke]', e.message)));
client.on('guildBanAdd', (b) => antiNuke(b.guild, 'ban').catch((e) => console.error('[antinuke]', e.message)));
client.on('webhooksUpdate', (ch) => { if (ch.guild) antiNuke(ch.guild, 'webhookCreate').catch((e) => console.error('[antinuke]', e.message)); });
setInterval(() => anCounter.prune(), 60_000).unref();

// ---------- 5) tickets (private channel per request, English UI) ----------
const TICKET_OPEN_ID = 'ticket_open';
const TICKET_CLOSE_ID = 'ticket_close';

function ticketPanel() {
  const embed = new EmbedBuilder().setColor(0x5865f2).setTitle('Support tickets')
    .setDescription('Need help or want to request work?\nPress the button below to open a private ticket. Only you and the staff can see it.')
    .setFooter({ text: 'One open ticket per person' });
  const btn = new ButtonBuilder().setCustomId(TICKET_OPEN_ID).setLabel('Open a ticket').setStyle(ButtonStyle.Primary).setEmoji('🎫');
  return { embeds: [embed], components: [new ActionRowBuilder().addComponents(btn)] };
}

async function isStaff(member) {
  if (!member) return false;
  if (member.id === OWNER_ID || member.id === member.guild.ownerId) return true;
  if (member.permissions.has(PermissionFlagsBits.ManageChannels)) return true;
  return TICKET_STAFF_ROLE_ID ? member.roles.cache.has(TICKET_STAFF_ROLE_ID) : false;
}

async function openTicket(i) {
  const guild = i.guild;
  const existing = state.tickets[i.user.id];
  if (existing) {
    const still = await guild.channels.fetch(existing).catch(() => null);
    if (still) return i.reply({ content: `You already have an open ticket: <#${existing}>`, ...ephemeral });
    delete state.tickets[i.user.id]; save();
  }
  const me = guild.members.me;
  const overwrites = [
    { id: guild.roles.everyone.id, deny: [PermissionFlagsBits.ViewChannel] },
    { id: i.user.id, allow: [PermissionFlagsBits.ViewChannel, PermissionFlagsBits.SendMessages, PermissionFlagsBits.ReadMessageHistory, PermissionFlagsBits.AttachFiles] },
    { id: me.id, allow: [PermissionFlagsBits.ViewChannel, PermissionFlagsBits.SendMessages, PermissionFlagsBits.ManageChannels, PermissionFlagsBits.ReadMessageHistory] },
  ];
  if (TICKET_STAFF_ROLE_ID) overwrites.push({ id: TICKET_STAFF_ROLE_ID, allow: [PermissionFlagsBits.ViewChannel, PermissionFlagsBits.SendMessages, PermissionFlagsBits.ReadMessageHistory] });
  const ch = await guild.channels.create({
    name: `ticket-${lib.ticketSlug(i.user.username)}`,
    type: ChannelType.GuildText,
    parent: TICKET_CATEGORY_ID || null,
    permissionOverwrites: overwrites,
    topic: `Ticket for ${i.user.id}`,
    reason: 'Support ticket',
  });
  state.tickets[i.user.id] = ch.id; save();
  const embed = new EmbedBuilder().setColor(0x2ecc71).setTitle('Ticket opened')
    .setDescription(`Hi <@${i.user.id}>, thanks for reaching out.\nPlease describe your request or question. Staff will reply as soon as possible.`)
    .setFooter({ text: 'Press Close when finished' });
  const close = new ButtonBuilder().setCustomId(TICKET_CLOSE_ID).setLabel('Close ticket').setStyle(ButtonStyle.Danger);
  await ch.send({ content: `<@${i.user.id}>`, embeds: [embed], components: [new ActionRowBuilder().addComponents(close)], allowedMentions: { users: [i.user.id] } });
  await i.reply({ content: `Your ticket is ready: <#${ch.id}>`, ...ephemeral });
  if (LOG_CHANNEL_ID) {
    const log = await client.channels.fetch(LOG_CHANNEL_ID).catch(() => null);
    if (log?.isTextBased()) log.send({ embeds: [new EmbedBuilder().setColor(0x3498db).setTitle('Ticket opened').setDescription(`${i.user.tag} (\`${i.user.id}\`) → <#${ch.id}>`).setTimestamp()], allowedMentions: { parse: [] } }).catch(() => {});
  }
}

async function closeTicket(i) {
  const ownerId = Object.keys(state.tickets).find((uid) => state.tickets[uid] === i.channelId);
  const staff = await isStaff(i.member);
  if (!ownerId) return i.reply({ content: 'This is not an open ticket.', ...ephemeral });
  if (!staff && i.user.id !== ownerId) return i.reply({ content: 'Only the ticket owner or staff can close this ticket.', ...ephemeral });
  delete state.tickets[ownerId]; save();
  await i.reply({ content: 'Closing this ticket in 5 seconds…' });
  if (LOG_CHANNEL_ID) {
    const log = await client.channels.fetch(LOG_CHANNEL_ID).catch(() => null);
    if (log?.isTextBased()) log.send({ embeds: [new EmbedBuilder().setColor(0x95a5a6).setTitle('Ticket closed').setDescription(`#${i.channel.name} closed by ${i.user.tag}`).setTimestamp()], allowedMentions: { parse: [] } }).catch(() => {});
  }
  setTimeout(() => i.channel.delete('Ticket closed').catch(() => {}), 5000);
}

// ---------- interactions ----------
client.on('interactionCreate', async (i) => {
  try {
    if (i.isChatInputCommand()) {
      if (await handleUtility(i)) return;
      if (i.commandName === 'ticket') {
        const sub = i.options.getSubcommand();
        if (sub === 'panel') {
          if (!(await isStaff(i.member))) return i.reply({ content: 'Only staff can post the ticket panel.', ...ephemeral });
          await i.channel.send(ticketPanel());
          return i.reply({ content: 'Ticket panel posted.', ...ephemeral });
        }
        if (sub === 'close') return closeTicket(i);
      }
      if (i.commandName === 'rolepanel') {
        if (!isOwner(i) && !i.memberPermissions?.has(PermissionFlagsBits.ManageRoles)) return i.reply({ content: 'You are not allowed to use this command.', ...ephemeral });
        if (!TOPICS.length) return i.reply({ content: 'No forums are configured (FORUM_IDS).', ...ephemeral });
        await i.deferReply(ephemeral);
        await setupRoles(i.guild);
        await i.channel.send(panel());
        return i.editReply('Role picker posted. Topic roles are ready.');
      }
      if (i.commandName === 'alarm') {
        if (!isOwner(i)) return i.reply({ content: 'Only the server owner can use this command.', ...ephemeral });
        const sub = i.options.getSubcommand();
        if (sub === 'set') {
          const t = lib.parseTime(i.options.getString('time', true));
          if (!t) return i.reply({ content: 'Invalid time. Use 24h format, e.g. `21:30`.', ...ephemeral });
          const offset = i.options.getInteger('utc_offset') ?? 9;
          state.alarm = { channelId: i.channelId, userId: i.user.id, hour: t.hour, minute: t.minute, offset,
            nextAt: lib.firstReminder(t.hour, t.minute, offset) };
          save();
          return i.reply({ content: `Alarm set for **${String(t.hour).padStart(2, '0')}:${String(t.minute).padStart(2, '0')}** (UTC${offset >= 0 ? '+' : ''}${offset}). First reminder: ${ts(state.alarm.nextAt)}, then every 7 days.`, ...ephemeral });
        }
        if (sub === 'status') {
          return i.reply({ content: state.alarm ? `Next reminder: ${ts(state.alarm.nextAt)} (every 7 days).` : 'No alarm is set. Use `/alarm set`.', ...ephemeral });
        }
        if (sub === 'done') {
          if (!state.alarm) return i.reply({ content: 'No alarm is set. Use `/alarm set`.', ...ephemeral });
          const a = state.alarm;
          a.nextAt = lib.firstReminder(a.hour, a.minute, a.offset);
          save();
          return i.reply({ content: `Great! Next reminder: ${ts(a.nextAt)}.`, ...ephemeral });
        }
        if (sub === 'off') { state.alarm = null; save(); return i.reply({ content: 'Alarm turned off.', ...ephemeral }); }
      }
    }
    if (i.isButton() && i.customId === TICKET_OPEN_ID) return openTicket(i);
    if (i.isButton() && i.customId === TICKET_CLOSE_ID) return closeTicket(i);
    if (i.isStringSelectMenu() && i.customId === 'topic_roles') {
      const picked = new Set(i.values);
      const member = await i.guild.members.fetch(i.user.id);
      const added = [], removed = [];
      for (const t of TOPICS) {
        const id = state.roles[t.key];
        if (!id) continue;
        const has = member.roles.cache.has(id);
        if (picked.has(t.key) && !has) { await member.roles.add(id); added.push(t.label); }
        if (!picked.has(t.key) && has) { await member.roles.remove(id); removed.push(t.label); }
      }
      const parts = [];
      if (added.length) parts.push(`Added: ${added.join(', ')}`);
      if (removed.length) parts.push(`Removed: ${removed.join(', ')}`);
      return i.reply({ content: parts.join('\n') || 'No changes.', ...ephemeral });
    }
  } catch (e) {
    console.error('[interaction]', e);
    const msg = { content: 'Something went wrong. Please try again later.', ...ephemeral };
    if (i.deferred || i.replied) i.followUp(msg).catch(() => {}); else i.reply(msg).catch(() => {});
  }
});

process.on('unhandledRejection', (e) => console.error('[unhandled]', e));
client.on('error', (e) => console.error('[client error]', e.message));
client.on('warn', (m) => console.warn('[warn]', m));
client.on('shardError', (e) => console.error('[shard error]', e.message));
client.on('shardDisconnect', (ev, id) => console.warn(`[shard ${id}] disconnected, code ${ev.code}`));
if (env('DEBUG_LOG') === '1') client.on('debug', (m) => console.log('[debug]', String(m).split(TOKEN).join('***')));
(async () => {
  const headers = { Authorization: `Bot ${TOKEN}` };
  try {
    const r = await fetch('https://discord.com/api/v10/users/@me', { headers });
    const j = await r.json().catch(() => ({}));
    console.log('[precheck] REST', r.status, r.status === 200 ? `bot=${j.username}` : '(token invalid or blocked)');
    const g = await fetch('https://discord.com/api/v10/gateway/bot', { headers });
    const gj = await g.json().catch(() => ({}));
    console.log('[precheck] gateway', g.status, gj.url || gj.message || '');
  } catch (e) { console.error('[precheck] cannot reach Discord REST:', e.message); }
})();
console.log('[boot] logging in...');
setTimeout(() => {
  if (!client.isReady()) console.log('[boot] not ready after 30s - check DISCORD_TOKEN, Server Members Intent and the host network');
}, 30_000);
client.login(TOKEN).catch((e) => { console.error('[login failed]', e.message); process.exit(1); });
