#!/usr/bin/env python3
"""
qplulz server provisioner.

Give it a bot token and a server link; it builds roles, categories, channels,
permissions and seed messages from layout.py. Standard library only.

    python3 qplulz_setup.py                      # interactive prompts
    python3 qplulz_setup.py -s discord.gg/xxxx   # token from DISCORD_BOT_TOKEN
    python3 qplulz_setup.py --dry-run            # print the plan, touch nothing

Safe to re-run: existing roles/channels with the same name are updated, not
duplicated, and seed messages are only posted into empty channels.
"""
import argparse
import getpass
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

import layout

API = os.environ.get("DISCORD_API_BASE", "https://discord.com/api/v10")
UA = "DiscordBot (https://github.com/qqppid/q, 1.0)"

PERM = {
    "create_invite": 1 << 0, "kick": 1 << 1, "ban": 1 << 2,
    "administrator": 1 << 3, "manage_channels": 1 << 4, "manage_guild": 1 << 5,
    "add_reactions": 1 << 6, "view_audit_log": 1 << 7, "priority_speaker": 1 << 8,
    "stream": 1 << 9, "view_channel": 1 << 10, "send_messages": 1 << 11,
    "manage_messages": 1 << 13, "embed_links": 1 << 14, "attach_files": 1 << 15,
    "read_history": 1 << 16, "mention_everyone": 1 << 17, "external_emoji": 1 << 18,
    "connect": 1 << 20, "speak": 1 << 21, "mute_members": 1 << 22,
    "deafen_members": 1 << 23, "move_members": 1 << 24, "use_vad": 1 << 25,
    "change_nickname": 1 << 26, "manage_nicknames": 1 << 27,
    "manage_roles": 1 << 28, "use_app_commands": 1 << 31,
    "manage_threads": 1 << 34, "create_public_threads": 1 << 35,
    "send_in_threads": 1 << 38, "moderate_members": 1 << 40,
}


def bits(names):
    value = 0
    for n in names:
        value |= PERM[n]
    return value


# --------------------------------------------------------------------------- #
# Discord REST client
# --------------------------------------------------------------------------- #

class DiscordError(Exception):
    def __init__(self, status, code, message):
        super().__init__(f"HTTP {status} / code {code}: {message}")
        self.status, self.code, self.message = status, code, message


class Client:
    def __init__(self, token):
        self.token = token

    def call(self, method, path, body=None, reason=None):
        data = json.dumps(body).encode() if body is not None else None
        for attempt in range(6):
            req = urllib.request.Request(API + path, data=data, method=method)
            req.add_header("Authorization", f"Bot {self.token}")
            req.add_header("User-Agent", UA)
            req.add_header("Content-Type", "application/json")
            if reason:
                req.add_header("X-Audit-Log-Reason", urllib.parse.quote(reason))
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    raw = resp.read()
                    if resp.headers.get("X-RateLimit-Remaining") == "0":
                        time.sleep(float(resp.headers.get("X-RateLimit-Reset-After", 0)) + 0.1)
                    return json.loads(raw) if raw else None
            except urllib.error.HTTPError as e:
                raw = e.read()
                try:
                    payload = json.loads(raw)
                except ValueError:
                    payload = {}
                if e.code == 429:
                    time.sleep(float(payload.get("retry_after", 1)) + 0.25)
                    continue
                if e.code >= 500:
                    time.sleep(2 ** attempt)
                    continue
                raise DiscordError(e.code, payload.get("code"),
                                   payload.get("message") or raw[:200].decode(errors="replace"))
            except urllib.error.URLError as e:
                if attempt == 5:
                    raise SystemExit(f"Network error: {e.reason}")
                time.sleep(2 ** attempt)
        raise SystemExit("Gave up after repeated rate limits / server errors.")


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def log(sym, msg):
    print(f" {sym} {msg}", flush=True)


def parse_server(text):
    text = text.strip()
    if re.fullmatch(r"\d{15,25}", text):
        return "id", text
    m = re.search(r"discord(?:app)?\.com/channels/(\d+)", text)
    if m:
        return "id", m.group(1)
    m = re.search(r"(?:discord\.gg|discord(?:app)?\.com/invite)/([\w-]+)", text)
    if m:
        return "invite", m.group(1)
    if re.fullmatch(r"[\w-]{2,32}", text):
        return "invite", text
    raise SystemExit("Could not understand the server link. Use an invite link or a server ID.")


def norm(name):
    return name.lower().replace(" ", "-")


def overwrite(role_id, allow=(), deny=()):
    return dict(id=role_id, type=0, allow=allow_bits(allow), deny=allow_bits(deny))


def allow_bits(names):
    return str(bits(names))


def merge_overwrites(items):
    merged = {}
    for o in items:
        cur = merged.setdefault(o["id"], dict(id=o["id"], type=0, allow=0, deny=0))
        cur["allow"] |= int(o["allow"])
        cur["deny"] |= int(o["deny"])
    return [dict(id=v["id"], type=0, allow=str(v["allow"]), deny=str(v["deny"]))
            for v in merged.values()]


class Plan:
    """Computes permission overwrites for a channel from the blueprint."""

    def __init__(self, everyone_id, role_ids, gated):
        self.everyone = everyone_id
        self.r = role_ids
        self.gated = gated

    def overwrites(self, access, readonly, voice):
        out = []
        see = ["view_channel"]
        staff_ids = [self.r[k] for k in layout.STAFF_RANKS]
        member_ids = [self.r[k] for k in layout.MEMBER_RANKS]

        if access == "member" and self.gated:
            out.append(overwrite(self.everyone, deny=see))
            out += [overwrite(i, allow=see) for i in member_ids]
        elif access == "staff":
            out.append(overwrite(self.everyone, deny=see))
            out += [overwrite(i, allow=see) for i in staff_ids]
        elif access == "appeals":
            out.append(overwrite(self.everyone, deny=see))
            out += [overwrite(i, allow=see + ["send_messages", "read_history"]) for i in staff_ids]
            out.append(overwrite(self.r["exiled"],
                                 allow=see + ["send_messages", "read_history"]))
            return merge_overwrites(out)

        if readonly:
            out.append(overwrite(self.everyone, deny=["send_messages",
                                                      "create_public_threads",
                                                      "send_in_threads"]))
            out += [overwrite(self.r[k], allow=["send_messages"])
                    for k in ("rook", "queen", "king", "bot")]

        if access != "staff":
            punish = ["connect", "speak", "stream"] if voice else \
                     ["send_messages", "add_reactions", "create_public_threads",
                      "send_in_threads"]
            out.append(overwrite(self.r["exiled"], deny=punish))
        return merge_overwrites(out)


# --------------------------------------------------------------------------- #
# Plan printing (dry run)
# --------------------------------------------------------------------------- #

def print_plan(gated):
    print("\nRoles (top to bottom)")
    for r in layout.ROLES:
        print(f"  {r['name']}")
    print(f"\nAccess mode: {'gated (Pawn+ required)' if gated else 'open (everyone can talk)'}")
    for cat in layout.CATEGORIES:
        print(f"\n{cat['name']}   [{cat['access']}]")
        for ch in cat["channels"]:
            flags = []
            if ch.get("readonly"):
                flags.append("read-only")
            if ch.get("type") == "voice":
                flags.append("voice")
            if ch.get("seed"):
                flags.append("seeded")
            print(f"  {ch['name']}" + (f"   ({', '.join(flags)})" if flags else ""))
    total = sum(len(c["channels"]) for c in layout.CATEGORIES)
    print(f"\n{len(layout.ROLES)} roles, {len(layout.CATEGORIES)} categories, {total} channels.")


# --------------------------------------------------------------------------- #
# Main provisioning
# --------------------------------------------------------------------------- #

def top_position(guild_roles, member_role_ids):
    return max((r["position"] for r in guild_roles if r["id"] in member_role_ids), default=0)


def provision(args):
    token = (args.token or os.environ.get("DISCORD_BOT_TOKEN")
             or getpass.getpass("Bot token (hidden): ")).strip()
    token = re.sub(r"^Bot\s+", "", token)
    server = args.server or input("Server link or ID: ")
    if not token or not server.strip():
        raise SystemExit("Token and server are both required.")

    api = Client(token)
    print()
    try:
        me = api.call("GET", "/users/@me")
    except DiscordError as e:
        if e.status == 401:
            raise SystemExit("The bot token was rejected (401). Check it and try again.")
        raise
    log("◈", f"Authenticated as {me['username']} ({me['id']})")

    kind, value = parse_server(server)
    if kind == "invite":
        try:
            inv = api.call("GET", f"/invites/{urllib.parse.quote(value)}")
        except DiscordError as e:
            raise SystemExit(f"Invite could not be resolved ({e.message}). "
                             "Use a valid invite, or pass the server ID instead.")
        guild_id = (inv.get("guild") or {}).get("id")
        if not guild_id:
            raise SystemExit("That invite does not point to a server.")
    else:
        guild_id = value

    try:
        guild = api.call("GET", f"/guilds/{guild_id}")
    except DiscordError as e:
        if e.status in (403, 404):
            url = ("https://discord.com/oauth2/authorize?client_id="
                   f"{me['id']}&scope=bot&permissions=8&guild_id={guild_id}")
            raise SystemExit("The bot is not in that server yet. Add it with:\n\n  "
                             f"{url}\n\nthen run this again.")
        raise
    log("◈", f"Target server: {guild['name']} ({guild_id})")

    roles = api.call("GET", f"/guilds/{guild_id}/roles")
    bot_member = api.call("GET", f"/guilds/{guild_id}/members/{me['id']}")
    bot_role_ids = set(bot_member["roles"])
    held = 0
    for r in roles:
        if r["id"] in bot_role_ids or r["id"] == guild_id:
            held |= int(r["permissions"])
    if not (held & PERM["administrator"]) and \
            not ((held & PERM["manage_roles"]) and (held & PERM["manage_channels"])):
        raise SystemExit("The bot needs Administrator (or Manage Roles + Manage Channels).")
    bot_top = top_position(roles, bot_role_ids)

    gated = not args.open
    print_plan(gated)
    print()
    if not args.yes:
        if input("Apply this layout? [y/N] ").strip().lower() != "y":
            raise SystemExit("Aborted.")

    # ---- wipe ---------------------------------------------------------------
    if args.wipe:
        channels = api.call("GET", f"/guilds/{guild_id}/channels")
        victims = [r for r in roles if r["id"] != guild_id and not r.get("managed")
                   and r["position"] < bot_top]
        print(f"\n--wipe will delete {len(channels)} channels and {len(victims)} roles.")
        if not args.yes and input("Type WIPE to confirm: ").strip() != "WIPE":
            raise SystemExit("Aborted.")
        for ch in channels:
            api.call("DELETE", f"/channels/{ch['id']}", reason="qplulz setup wipe")
            log("✕", f"deleted channel {ch['name']}")
        for r in victims:
            api.call("DELETE", f"/guilds/{guild_id}/roles/{r['id']}", reason="qplulz setup wipe")
            log("✕", f"deleted role {r['name']}")
        roles = api.call("GET", f"/guilds/{guild_id}/roles")

    # ---- @everyone ----------------------------------------------------------
    print("\nRoles")
    everyone_perms = layout.MEMBER_PERMS if not gated else ["view_channel", "read_history"]
    api.call("PATCH", f"/guilds/{guild_id}/roles/{guild_id}",
             dict(permissions=str(bits(everyone_perms))), reason="qplulz setup")
    log("◈", f"@everyone base permissions ({'open' if not gated else 'gated'})")

    # ---- roles --------------------------------------------------------------
    role_ids = {}
    for spec in layout.ROLES:
        body = dict(name=spec["name"], permissions=str(bits(spec["perms"])),
                    color=spec["color"], hoist=spec["hoist"], mentionable=False)
        existing = next((r for r in roles if r["name"] == spec["name"] and not r.get("managed")), None)
        if existing:
            api.call("PATCH", f"/guilds/{guild_id}/roles/{existing['id']}", body, reason="qplulz setup")
            role_ids[spec["key"]] = existing["id"]
            log("↻", f"updated {spec['name']}")
        else:
            created = api.call("POST", f"/guilds/{guild_id}/roles", body, reason="qplulz setup")
            role_ids[spec["key"]] = created["id"]
            log("+", f"created {spec['name']}")

    # order: King highest, directly beneath the bot's own role
    roles = api.call("GET", f"/guilds/{guild_id}/roles")
    bot_top = top_position(roles, bot_role_ids)
    if bot_top > len(layout.ROLES):
        order = [{"id": role_ids[s["key"]], "position": bot_top - 1 - i}
                 for i, s in enumerate(layout.ROLES)]
        api.call("PATCH", f"/guilds/{guild_id}/roles", order, reason="qplulz setup")
        log("◈", "role hierarchy ordered")
    else:
        log("!", "Bot role is too low to order the ranks. Drag the bot's role to the top "
                 "of the role list and re-run.")

    # ---- channels -----------------------------------------------------------
    print("\nChannels")
    existing_channels = api.call("GET", f"/guilds/{guild_id}/channels")
    plan = Plan(guild_id, role_ids, gated)
    channel_ids = {}   # key -> id for seeding
    layout_positions = []
    TEXT, VOICE, CATEGORY = 0, 2, 4

    def upsert(payload, ctype, parent_id):
        match = next((c for c in existing_channels
                      if c["type"] == ctype and norm(c["name"]) == norm(payload["name"])
                      and (c.get("parent_id") or None) == parent_id), None)
        body = dict(payload, type=ctype)
        if parent_id:
            body["parent_id"] = parent_id
        if match:
            patch = {k: v for k, v in body.items() if k != "type"}
            api.call("PATCH", f"/channels/{match['id']}", patch, reason="qplulz setup")
            log("↻", payload["name"])
            return match["id"]
        created = api.call("POST", f"/guilds/{guild_id}/channels", body, reason="qplulz setup")
        existing_channels.append(created)
        log("+", payload["name"])
        return created["id"]

    for ci, cat in enumerate(layout.CATEGORIES):
        cat_ow = plan.overwrites(cat["access"], False, False) if cat["access"] != "public" else []
        if cat["access"] == "member" and not gated:
            cat_ow = []
        cat_id = upsert(dict(name=cat["name"], permission_overwrites=cat_ow), CATEGORY, None)
        layout_positions.append(dict(id=cat_id, position=ci, parent_id=None))
        for chi, ch in enumerate(cat["channels"]):
            voice = ch.get("type") == "voice"
            access = ch.get("access", cat["access"])
            payload = dict(name=ch["name"],
                           permission_overwrites=plan.overwrites(access, ch.get("readonly", False), voice))
            if not voice and ch.get("topic"):
                payload["topic"] = ch["topic"]
            ch_id = upsert(payload, VOICE if voice else TEXT, cat_id)
            layout_positions.append(dict(id=ch_id, position=chi, parent_id=cat_id))
            if ch.get("seed"):
                channel_ids[ch["seed"]] = ch_id

    api.call("PATCH", f"/guilds/{guild_id}/channels", layout_positions, reason="qplulz setup")
    log("◈", "channel order applied")

    # ---- seed messages ------------------------------------------------------
    print("\nMessages")
    for key, ch_id in channel_ids.items():
        if api.call("GET", f"/channels/{ch_id}/messages?limit=1"):
            log("·", f"{key}: channel not empty, skipped")
            continue
        for emb in layout.MESSAGES[key]:
            api.call("POST", f"/channels/{ch_id}/messages", dict(embeds=[emb]))
        log("+", f"{key}: posted")

    # ---- finishing touches --------------------------------------------------
    print("\nFinish")
    if not args.keep_name and guild["name"] != layout.SERVER_NAME:
        try:
            api.call("PATCH", f"/guilds/{guild_id}", dict(name=layout.SERVER_NAME), reason="qplulz setup")
            log("↻", f"server renamed to {layout.SERVER_NAME}")
        except DiscordError as e:
            log("!", f"could not rename server: {e.message}")
    try:
        api.call("PUT", f"/guilds/{guild_id}/members/{guild['owner_id']}/roles/{role_ids['king']}",
                 reason="qplulz setup")
        log("♔", "owner crowned")
    except DiscordError as e:
        log("!", f"could not assign King to the owner: {e.message}")

    print("\nDone. Reset the bot token in the Developer Portal if it was shared anywhere.")
    if gated:
        print("Gated mode: new members only see GATEWAY until given ♙ Pawn "
              "(use any auto-role bot, or re-run with --open).")


def main():
    p = argparse.ArgumentParser(description="Provision the qplulz Discord server.")
    p.add_argument("-t", "--token", help="bot token (or env DISCORD_BOT_TOKEN, or prompt)")
    p.add_argument("-s", "--server", help="invite link, channel URL or server ID")
    p.add_argument("--open", action="store_true",
                   help="everyone can see and talk in member channels (ranks are cosmetic)")
    p.add_argument("--wipe", action="store_true",
                   help="delete ALL existing channels and unmanaged roles first")
    p.add_argument("--keep-name", action="store_true", help="do not rename the server")
    p.add_argument("-y", "--yes", action="store_true", help="skip confirmations")
    p.add_argument("--dry-run", action="store_true", help="print the plan and exit")
    args = p.parse_args()

    if args.dry_run:
        print_plan(not args.open)
        return
    try:
        provision(args)
    except DiscordError as e:
        hint = ""
        if e.code == 50013 or e.status == 403:
            hint = ("\nThe bot lacks permission or its role is below the target. "
                    "Give it Administrator and move its role to the top.")
        raise SystemExit(f"\nDiscord API error: {e}{hint}")
    except KeyboardInterrupt:
        raise SystemExit("\nInterrupted.")


if __name__ == "__main__":
    main()
