# qplulz server provisioner

Builds the whole qplulz Discord server (ranks, categories, channels, permissions, seed messages) from a bot token and a server link. Python 3.8+, no dependencies.

## 1. Create the bot
1. https://discord.com/developers/applications -> New Application -> Bot -> copy the token.
2. Invite it to your server with Administrator (the script prints this link if the bot is missing):
   `https://discord.com/oauth2/authorize?client_id=<APP_ID>&scope=bot&permissions=8`
3. In Server Settings -> Roles, drag the bot's role to the top.

## 2. Run
```bash
python3 qplulz_setup.py                       # prompts for token (hidden) + link
python3 qplulz_setup.py -s discord.gg/abc123  # token from env DISCORD_BOT_TOKEN
python3 qplulz_setup.py --dry-run             # preview, touches nothing
```
`-s` accepts an invite link, a channel URL, or a raw server ID.

| Flag | Effect |
|---|---|
| `--open` | Everyone can see and talk; ranks are cosmetic. Default is gated: members need Pawn, strangers only see GATEWAY. |
| `--wipe` | Delete ALL existing channels and unmanaged roles first (asks for confirmation). |
| `--keep-name` | Do not rename the server to `qplulz`. |
| `-y` | Skip confirmations. |

Re-running is safe: existing roles/channels are updated, not duplicated; seed messages only go into empty channels.

## Layout
- Ranks: King, Queen, Rook, Bishop, Knight, Pawn, Automata (bots), Exiled (muted).
- GATEWAY, COMMUNITY, OFFENSIVE OPS, DEFENSIVE OPS, DEVELOPMENT, TOOLSMITHING, CTF & LABS, INTELLIGENCE, VOICE, COMMAND (staff), EXILE (appeals).
- Exiled members cannot speak anywhere and can only see the appeals channel.
- Edit `layout.py` to change anything.

## Security
Never paste the token in chats or commit it. Reset it in the Developer Portal after setup.
