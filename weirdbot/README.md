# weirdbot

Discord bot (Node 20+, discord.js v14) for the insomnia server. Everything the bot says is in English.

## Features
1. **Welcome / goodbye** - posts an embed with the member's avatar and ID in `JOIN_CHANNEL_ID` when someone joins and in `LEAVE_CHANNEL_ID` when someone leaves.
2. **Auto member role** - every new human member gets `MEMBER_ROLE_ID` automatically.
3. **Topic role picker** - `/rolepanel` posts a select menu (crypto, forensic, misc, osint, pwnable, reversing, web).
   Each topic role can **read and reply** in its forum (not create posts). Users can change their choice any time.
4. **Weirdhost alarm** - `/alarm set time:21:30` reminds you every 7 days to renew the host.
   `/alarm status`, `/alarm done` (renewed, restart cycle), `/alarm off`. Owner only.

## Discord setup
- Developer Portal -> Bot -> enable **Server Members Intent** (privileged, needed for join/leave events).
- Invite with permissions: View Channels, Send Messages, Embed Links, Manage Roles, Manage Channels.
- The bot's role must be **above** the MEMBER role and the topic roles.

## Run on Weirdhost
1. Upload this folder, set the startup command to `npm install && npm start`.
2. Set env vars from `.env.example` in the panel (at least `DISCORD_TOKEN`).
3. In Discord run `/rolepanel` once, in the ROLES channel (creates the topic roles, unlocks replies in the forums, posts the picker).
4. Run `/alarm set time:HH:MM` in the channel where you want reminders.

State (topic role ids and the alarm) lives in `data/state.json`. Keep that folder on persistent storage.

## Test
`npm test` checks the time helpers.

## Anti-nuke (optional)
Set `ANTINUKE_ENABLED=1` and it watches for mass channel deletion, mass role deletion, mass bans and webhook creation.
If one user does `ANTINUKE_LIMIT` of these inside `ANTINUKE_WINDOW_SEC` seconds, the bot bans (or kicks, or only logs) that user and posts a report.
- The owner, the guild owner, the bot itself and `ANTINUKE_WHITELIST_IDS` are never touched.
- The bot can only act on people whose top role is below its own role. Anything else is reported for staff.
- Needs the **Server Members** and **Moderation** intents (Moderation is `GuildModeration`, no portal toggle).
- The bot role needs **Ban Members** and **View Audit Log**.

## Tickets (optional)
- Run `/ticket panel` in a channel (staff only) to post the panel with an **Open a ticket** button.
- Each press creates a private channel for that user and the staff. One open ticket per person.
- **Close ticket** deletes the channel after 5 seconds. The owner, staff, or the ticket owner can close it.
- Needs the bot permissions **Manage Channels** and **View Channels**.

