# qbot (Node)

Owner-only chat via `@Q?` mention + optional `@everyone` ping watch, using the Claude Code CLI in headless mode.

## Discord setup
1. Developer Portal → Bot → turn ON **Message Content Intent**.
2. Bot permissions: View Channel, Send Messages, Embed Links, Read Message History, Moderate Members (for watch).
3. Bot role must be ABOVE the users it can time out.

## Claude auth (no browser on the host)
On your own PC (logged in to Claude): `claude setup-token` → copy the token → set `CLAUDE_CODE_OAUTH_TOKEN` on the host.
Do NOT set `ANTHROPIC_API_KEY` (it switches to API billing).
Check flags on the host: `npx claude --help` (this code uses `-p`, `--output-format`, `--append-system-prompt`, `--tools ""`, `--max-turns`; adjust if your CLI version differs).

## Run
```
npm install
cp .env.example .env   # or set env vars in the host panel
npm start
```
Host start command: `npm start` (Node 20+ recommended; Node 22 has process.loadEnvFile).

## Safety
- Chat replies only to OWNER_ID. Others are ignored (don't route other people's requests through your plan).
- The CLI runs with tools disabled, prompt via stdin, one call at a time.
- Watch mode only times out at confidence >= 0.85, everything else is logged. Review the logs.
