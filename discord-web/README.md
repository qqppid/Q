# discord-web

Owner-only web chat for one Discord server, served as Vercel functions.
The bot token stays on the server (api/*.js). The browser only talks to /api/*
and only after logging in with OWNER_PASSWORD (HttpOnly signed cookie, 12h).

## Deploy (Vercel)
1. Discord Developer Portal: create a new bot (or reuse none of the other tokens),
   enable **Message Content Intent**, invite it to the server with
   View Channel, Send Messages, Read Message History.
2. Vercel: New Project → import this repo → **Root Directory = discord-web** → no build command.
3. Add env vars from `.env.example` (DISCORD_TOKEN, GUILD_ID, OWNER_PASSWORD, SESSION_SECRET).
4. Deploy, then open the site and log in.

## Notes
- Only channels in GUILD_ID are readable/writable.
- Messages sent from the web use `allowed_mentions: { parse: [] }`, so @everyone/@here can't be pinged from it.
- Polling every 5s. Rotate the bot token if it ever leaks, and rotate OWNER_PASSWORD / SESSION_SECRET too.
