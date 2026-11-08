"""
qplulz server blueprint.

Everything the provisioner builds is declared here. Edit freely:
names, colours, permissions, channels and seed messages.

Permission names are resolved by qplulz_setup.py (see its PERM table).
Chess pieces are used for ranks, plain unicode symbols for structure.
No emoji are used anywhere.
"""

SERVER_NAME = "qplulz"

# ----------------------------------------------------------------------------
# Permissions
# ----------------------------------------------------------------------------

# What an ordinary, accepted member can do.
MEMBER_PERMS = [
    "view_channel", "read_history", "send_messages", "send_in_threads",
    "create_public_threads", "embed_links", "attach_files", "add_reactions",
    "external_emoji", "connect", "speak", "use_vad", "stream",
    "use_app_commands", "change_nickname", "create_invite",
]

MOD_PERMS = [
    "manage_messages", "manage_threads", "kick", "ban", "moderate_members",
    "view_audit_log", "mute_members", "deafen_members", "move_members",
    "manage_nicknames", "priority_speaker",
]

# ----------------------------------------------------------------------------
# Ranks (highest first). `key` is used internally by the channel layout.
# ----------------------------------------------------------------------------

ROLES = [
    dict(key="king",    name="♔ King",    color=0xF1C40F, hoist=True,
         perms=["administrator"]),
    dict(key="queen",   name="♕ Queen",   color=0xB0191F, hoist=True,
         perms=MEMBER_PERMS + MOD_PERMS + ["manage_channels", "manage_roles",
                                           "mention_everyone", "manage_guild"]),
    dict(key="rook",    name="♖ Rook",    color=0x3498DB, hoist=True,
         perms=MEMBER_PERMS + MOD_PERMS),
    dict(key="bishop",  name="♗ Bishop",  color=0x9B59B6, hoist=True,
         perms=MEMBER_PERMS),
    dict(key="knight",  name="♘ Knight",  color=0x1ABC9C, hoist=True,
         perms=MEMBER_PERMS),
    dict(key="pawn",    name="♙ Pawn",    color=0x95A5A6, hoist=False,
         perms=MEMBER_PERMS),
    dict(key="bot",     name="⌬ Automata", color=0x607D8B, hoist=True,
         perms=MEMBER_PERMS + ["manage_messages"]),
    dict(key="exiled",  name="⊘ Exiled",  color=0x2C2F33, hoist=False,
         perms=[]),
]

# Ranks that count as "inside the walls" (can see member channels).
MEMBER_RANKS = ["pawn", "knight", "bishop", "rook", "queen", "king", "bot"]
STAFF_RANKS = ["rook", "queen", "king", "bot"]

# ----------------------------------------------------------------------------
# Channels
#
# access:
#   public   everyone sees it
#   member   Pawn and above (or everyone, when run with --open)
#   staff    Rook / Queen / King only
#   appeals  Exiled + staff only
# readonly: only staff and bots may post
# type:     text (default) or voice
# seed:     key into MESSAGES, posted once if the channel is empty
# ----------------------------------------------------------------------------

CATEGORIES = [
    dict(name="━━ GATEWAY ━━", access="public", channels=[
        dict(name="◈┃welcome", readonly=True, seed="welcome",
             topic="Start here. Who we are and how this place is structured."),
        dict(name="◈┃directive", readonly=True, seed="directive",
             topic="There are no rules. There are consequences."),
        dict(name="◈┃announcements", readonly=True,
             topic="Official notices from the crown."),
        dict(name="◈┃sanctions", readonly=True,
             topic="Public record of enforcement actions."),
    ]),
    dict(name="━━ COMMUNITY ━━", access="member", channels=[
        dict(name="▸┃general",
             topic="Main lobby. Keep it sharp."),
        dict(name="▸┃introductions",
             topic="State your background, focus and what you are building."),
        dict(name="▸┃help-desk",
             topic="Stuck? Show your work, then ask."),
        dict(name="▸┃off-topic",
             topic="Everything that is not security or code."),
        dict(name="▸┃media",
             topic="Screenshots, clips, setups and desk shots."),
    ]),
    dict(name="━━ OFFENSIVE OPS ━━", access="member", channels=[
        dict(name="▸┃recon-osint",
             topic="Reconnaissance, OSINT and attack surface mapping."),
        dict(name="▸┃web-exploitation",
             topic="Web application testing: methodology, bypasses, write-ups."),
        dict(name="▸┃network-infrastructure",
             topic="Network and infrastructure penetration testing."),
        dict(name="▸┃active-directory",
             topic="AD attack paths, tradecraft and hardening notes."),
        dict(name="▸┃red-team-tradecraft",
             topic="C2, evasion, operations and adversary emulation."),
        dict(name="▸┃exploit-development",
             topic="Memory corruption, fuzzing, primitives and mitigations."),
        dict(name="▸┃ai-llm-security",
             topic="Attacking and defending AI systems and LLM applications."),
        dict(name="▸┃hardware-wireless",
             topic="Embedded, RF, IoT and physical security."),
        dict(name="▸┃bug-bounty",
             topic="Programs, scopes, findings and payout strategy."),
    ]),
    dict(name="━━ DEFENSIVE OPS ━━", access="member", channels=[
        dict(name="▸┃malware-analysis",
             topic="Static and dynamic analysis, unpacking, family tracking."),
        dict(name="▸┃reverse-engineering",
             topic="Binaries, firmware, protocols and file formats."),
        dict(name="▸┃dfir-forensics",
             topic="Incident response and digital forensics."),
        dict(name="▸┃threat-intel",
             topic="Actors, campaigns, IOCs and reporting."),
        dict(name="▸┃detection-engineering",
             topic="Sigma, YARA, KQL, telemetry and detection logic."),
        dict(name="▸┃cloud-security",
             topic="Cloud, containers and identity attack and defence."),
    ]),
    dict(name="━━ DEVELOPMENT ━━", access="member", channels=[
        dict(name="▸┃dev-general",
             topic="Architecture, tooling and engineering discussion."),
        dict(name="▸┃python",
             topic="Python in all its forms."),
        dict(name="▸┃systems-programming",
             topic="C, C++, Rust, Go and assembly."),
        dict(name="▸┃web-dev",
             topic="Frontend, backend and APIs."),
        dict(name="▸┃automation-scripting",
             topic="Bash, PowerShell and glue code that saves hours."),
        dict(name="▸┃devops-infra",
             topic="Homelabs, CI/CD, containers and infrastructure as code."),
        dict(name="▸┃code-review",
             topic="Post code. Receive honest feedback."),
    ]),
    dict(name="━━ TOOLSMITHING ━━", access="member", channels=[
        dict(name="▸┃tool-showcase",
             topic="Ship it here. Repos, demos and release notes."),
        dict(name="▸┃tool-requests",
             topic="Ideas worth building. Claim them."),
        dict(name="▸┃payloads-wordlists",
             topic="Payload collections, wordlists and fuzzing corpora."),
        dict(name="▸┃cheatsheets",
             topic="Commands, one-liners and quick references."),
        dict(name="▸┃collab-projects",
             topic="Find partners for larger builds."),
    ]),
    dict(name="━━ CTF & LABS ━━", access="member", channels=[
        dict(name="▸┃ctf-general",
             topic="Team-ups, schedules and strategy."),
        dict(name="▸┃writeups",
             topic="Solved something? Document it."),
        dict(name="▸┃lab-boxes",
             topic="HTB, THM, VulnHub and self-hosted ranges. Spoilers in threads."),
        dict(name="▸┃certifications",
             topic="OSCP, OSEP, CRTO and the rest of the alphabet."),
    ]),
    dict(name="━━ INTELLIGENCE ━━", access="member", channels=[
        dict(name="◈┃cve-feed", readonly=True,
             topic="Automated vulnerability feed."),
        dict(name="▸┃security-news",
             topic="Breaches, disclosures and industry movement."),
        dict(name="▸┃research-papers",
             topic="Papers, talks and conference material."),
        dict(name="▸┃learning-resources",
             topic="Courses, books, labs and roadmaps."),
        dict(name="▸┃career",
             topic="Roles, interviews, freelancing and contracts."),
    ]),
    dict(name="━━ VOICE ━━", access="member", channels=[
        dict(name="◉┃Lounge", type="voice"),
        dict(name="◉┃Ops Room Alpha", type="voice"),
        dict(name="◉┃Ops Room Bravo", type="voice"),
        dict(name="◉┃Deep Work", type="voice"),
        dict(name="◉┃AFK", type="voice"),
    ]),
    dict(name="━━ COMMAND ━━", access="staff", channels=[
        dict(name="◇┃staff-chat", topic="Court proceedings."),
        dict(name="◇┃mod-log", topic="Automated moderation log."),
        dict(name="◇┃audit-feed", topic="Joins, leaves and role changes."),
        dict(name="◇┃bot-ops", topic="Bot configuration and testing."),
        dict(name="◉┃Command Deck", type="voice"),
    ]),
    dict(name="━━ EXILE ━━", access="appeals", channels=[
        dict(name="⊘┃appeals", seed="appeals",
             topic="One appeal. Make it count."),
    ]),
]

# ----------------------------------------------------------------------------
# Seed messages (posted once per empty channel)
# ----------------------------------------------------------------------------

TEAL = 0x16A085
CRIMSON = 0xB0191F
GREY = 0x2C2F33

MESSAGES = {
    "welcome": [
        dict(
            title="qplulz",
            color=TEAL,
            description=(
                "A workshop for people who break things and build things.\n"
                "Penetration testing, security research, software engineering "
                "and tool development, discussed by practitioners."
            ),
            fields=[
                dict(name="Domains", inline=False, value=(
                    "▸ Offensive operations and exploit development\n"
                    "▸ Defensive research, DFIR and detection\n"
                    "▸ Software development and automation\n"
                    "▸ Toolsmithing: build it, ship it, break it"
                )),
                dict(name="Orientation", inline=False, value=(
                    "Read the directive. Introduce yourself. Contribute something "
                    "before you ask for something."
                )),
            ],
        ),
        dict(
            title="The Board",
            color=GREY,
            description="Rank is earned and can be revoked.",
            fields=[
                dict(name="♔ King",   value="Owner. Final authority.", inline=False),
                dict(name="♕ Queen",  value="Administration. Runs the server day to day.", inline=False),
                dict(name="♖ Rook",   value="Moderation. Enforces the directive.", inline=False),
                dict(name="♗ Bishop", value="Senior contributors and trusted researchers.", inline=False),
                dict(name="♘ Knight", value="Active members with proven work.", inline=False),
                dict(name="♙ Pawn",   value="Every member starts here.", inline=False),
            ],
        ),
    ],
    "directive": [
        dict(
            title="DIRECTIVE",
            color=CRIMSON,
            description="**There are no rules. There are consequences.**",
            fields=[
                dict(name="Doctrine", inline=False, value=(
                    "No rulebook is published. You are expected to bring competence, "
                    "discretion and judgement. If you need a list of what not to do, "
                    "you are not ready for this room."
                )),
                dict(name="Consequences", inline=False, value=(
                    "♙ Warning\n"
                    "♘ Timeout\n"
                    "⊘ Exile (muted, appeals open)\n"
                    "♖ Removal\n"
                    "♔ Permanent ban\n\n"
                    "Staff may skip any step. Severity is decided by impact, "
                    "not by precedent."
                )),
                dict(name="Verdict", inline=False, value=(
                    "Staff decisions are final. One appeal may be filed in "
                    "the exile channel. Sanctions are recorded publicly."
                )),
                dict(name="Jurisdiction", inline=False, value=(
                    "Discord's Terms of Service and applicable law outrank this "
                    "directive. Anything that endangers the server is removed on "
                    "sight, without the ladder."
                )),
            ],
        ),
    ],
    "appeals": [
        dict(
            title="APPEALS",
            color=GREY,
            description=(
                "You have been exiled. State what happened, what you understand "
                "about it, and why the sanction should be lifted.\n\n"
                "Staff will review once. Keep it factual and brief."
            ),
        ),
    ],
}
