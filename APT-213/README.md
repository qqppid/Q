# APT-213 — DFIR Writeup

**Category:** Digital Forensics / Incident Response
**Final flag:** `acsc{6E0A09ED3144A157D2870299B8C8DB1D}`

| # | Question | Answer |
|---|---|---|
| 1 | First successful access from the attacker's IP (system local time) | `2025/05/30_05:42:17` |
| 2 | Artifact the attacker took lateral-movement credentials from | `C:\Users\ethan\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite` |
| 3 | How the attacker kept control (string explicitly marked `flag3`) | `uJhWtXAo8t3FA9xz5LqM7d91jRQc1KpXvZ` |
| 4 | MD5 of the persistence backdoor | `F4894BE684E7B0E03B47EE0171DFE028` |

---

## 1. Challenge and evidence

> In May 2025 the company's security systems detected abnormal access attempts from external sources, followed by privilege escalation, remote control and unauthorized modifications across several assets. The DFIR team is asked to establish the scope, origin and impact of an intrusion attributed to APT-213.

The handout zip only contains a Google Drive link. The folder holds:

| File | Size | Notes |
|---|---|---|
| `ACSC2025.E01` | 12.8 GB | FTK Imager 4.5.0.3 image of a 60 GiB VMware disk |
| `ACSC2025.E01.txt` | 987 B | Acquisition log: MD5 `55e02a03f2adb3a8cc251a27a6114885`, SHA1 `d0fde13f21a51fd59a06a1e85fe451ad7b61d090` |
| `APT-213.png` | 1.2 MB | Cover art only |

Flag format: `acsc{MD5(flag1_flag2_flag3_flag4)}`, hash in uppercase. Example from the challenge, which reproduces exactly:
`md5("2025/05/05_05:05:05_C:\Windows\System32\calc.exe_flag3_E2B19C8B2BEAF5A69319943A96DAFC05")` → `9A8B7DC52CA9E629189916BC9CCA7DED`.

### Triage

- `ewfverify` → hashes match the acquisition log.
- `mmls` → GPT disk; the Windows NTFS volume starts at sector **239616**.
- Host `DESKTOP-OKG4OR5`, Windows 10 build 19041, a single user profile **`ethan`**.
- Time zone (SYSTEM\ControlSet001\Control\TimeZoneInformation): `TimeZoneKeyName = Pacific Standard Time`, `Bias = 480`, **`ActiveTimeBias = 420`**. Daylight saving is active on 30 May, so local time is **UTC-7 (PDT)**. Files named with local timestamps confirm this. For example, `dd_vcredist_amd64_20250530055927.log` was created at 12:59:27 UTC.

Tools used: The Sleuth Kit (`fls`, `icat`, `istat`, `ifind`, `mactime`), libewf (`ewfverify`, `ewfexport`), `python-evtx`, `python-registry`, `regipy` (transaction-log replay), `dissect.util` (Win10 MAM prefetch decompression), Pillow. I also wrote small custom parsers for the RDP bitmap cache, the Chrome blockfile cache, the PyInstaller CArchive and `$UsnJrnl:$J`. Samples were only parsed statically; nothing from the image was executed.

> Note: the E01 chunks are compressed, so grepping the `.E01` file directly misses data. Keyword sweeps must run over a decompressed stream (`ewfexport -u -f raw -t - ACSC2025.E01 | scanner`).

---

## 2. Timeline (UTC, from event logs, `$MFT`, `$UsnJrnl`, prefetch, Amcache, Chrome)

| Time (UTC) | Event |
|---|---|
| 11:31:06 | W32Time NTP sync corrects the VM clock (from 31 May 03:31 to 30 May 11:31). The clock is accurate from here. |
| 11:49:53 | `ethan` creates a Sticky Note: `192.168.190.128 / admin / FunnyMonkey!@` |
| 12:01:01 – 12:41:04 | RDP/NTLM brute force from **213.180.180.154** against `Administrator`, `admin` and `ethan`: about 27,400 × 4625 events and 1,952 × RDP 261 events |
| 12:41:04 | Brute-forcer validates `ethan`'s password: 4624 type 3 (no workstation name) and RCM 1149 |
| **12:42:17** | **Attacker's RDP session**: 4624 with `WorkstationName=DESKTOP-JNFN8UK`, RCM 1149, LSM 25 "Session reconnection succeeded" from 213.180.180.154 |
| 12:43:12 | `C:\Users\Public\Documents\NetBScanner.exe` dropped. It scans `192.168.72.0–255` (`NetBScanner.cfg` written 12:45:15). |
| 12:45:41 – 12:49:20 | `mstsc` → **192.168.72.128** (`DESKTOP-0PCH4U9`) as `admin`. This is the lateral movement. |
| 12:46:09 | `svchosts.exe` (PySilon Discord RAT) dropped in Public\Documents, then copied to the remote host over the RDP clipboard and run as administrator |
| 12:46:41 – 12:47:10 | Attacker logs into Discord web in `ethan`'s Chrome and opens guild "LYM's Server" (the RAT's C2) |
| 12:52:24 – 12:53:25 | `loadconf.exe` and `loadconf.zip` staged in Public\Documents, uploaded via Discord to the remote host, then deleted |
| 12:55:10 – 12:55:25 | Second, 15-second RDP look at the remote host |
| ~12:57 | Ransom note `How To Restore Your Files.txt` appears on the remote host |
| 12:59:07 – 13:00:36 | `dll_loader.exe` installs the `wlbsctrl.dll` / IKEEXT persistence (see Flag 4), then is deleted |
| 13:02:46 – 13:02:52 | Anti-forensics: W32Time set to `NoSync`, clock moved **+4 h** (13:02:52 → 17:02:47) |
| 13:03:40 | RAT screenshot of the ransom note posted to Discord and cached by Chrome |
| 17:04:59 (shifted clock) | Attacker session disconnects; the real user returns and searches "my conputer seems to be hacked" |

---

## 3. Flag 1 — Initial access

**Security.evtx** holds 27,411 failed logons (4625). Almost all come from `213.180.180.154`, cycling through three accounts, roughly 9,100 attempts each:

```
LogonType=3  IpAddress=213.180.180.154  TargetUserName=Administrator / admin / ethan
```

`TerminalServices-RemoteConnectionManager/Operational` shows 1,952 × event 261 ("listener RDP-Tcp received a connection"). This is RDP brute force using NLA (NTLM).

There are two "successful" moments from that IP:

| UTC | Source | What it is |
|---|---|---|
| 12:41:04.29 | 4624 type 3, `NtLmSsp`, **no workstation name**; RCM 1149 `ethan` from 213.180.180.154 | The brute-force tool's credential hit. It kicks the console session (LSM 40/24) but never gets a desktop. |
| **12:42:17.25** | 4624 type 3 with **`WorkstationName=DESKTOP-JNFN8UK`**; RCM 1149; **LSM 25 "Session reconnection succeeded, Source Network Address: 213.180.180.154"**; then 4624 type 7 unlock at 12:42:25 | The attacker's real RDP client reconnecting to `ethan`'s session 2. This is the first actual access. |

The question asks for the first successful *access* "where the attacker's IP was identified", so the answer is the 12:42:17 session. A brute-forcer's NLA check is an authentication, not an access. Submissions built on `12:41:04` (UTC, UTC-7, UTC-8, KST, …) were all rejected.

Convert to system time: `ActiveTimeBias = 420`, so UTC-7 (PDT): 12:42:17 UTC → **05:42:17**.

The +4 h clock change at 13:02 happens after this event, so the logged time is unaffected.

```
Flag 1 = 2025/05/30_05:42:17
```

---

## 4. Flag 2 — Credentials used for lateral movement

The attacker's own artifacts show who they logged in as on the second machine:

- `NTUSER.DAT\...\Explorer\RunMRU`: `cmd`, then `mstsc`.
- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Servers\192.168.72.128`: `UsernameHint = admin`.
- `TerminalServices-RDPClient/Operational` event 1029 stores `base64(sha256(UTF-16LE(username)))`:
  `dSPGKr23Yoxana2Pl9jYxcBA7eNlNeUxqKN0i2yufgA=` = **`admin`**.
- `CredentialUIBroker.exe` prefetch shows a credential prompt at 12:45:39.

`ethan`'s Credential Manager, browser password stores and Slack held nothing relevant. The credential is in **Sticky Notes** (`plum.sqlite`; the rows are still in `plum.sqlite-wal`):

```sql
SELECT Text FROM Note;
-- \id=528ea842-... 192.168.190.128
-- \id=45c42280-... admin
-- \id=fee78bfa-... FunnyMonkey!@
```

The note was created at 11:49:53 UTC, before the intrusion, and was open (`IsOpen=1`) on the desktop the attacker reconnected to.

The stale IP (`192.168.190.128`) explains why the attacker ran **NetBScanner** over `192.168.72.0/24` first. They then reused `admin / FunnyMonkey!@` against the live host `192.168.72.128`.

A full decompressed-disk sweep finds `FunnyMonkey` only in Sticky Notes data, plus copies in the pagefile and memory.

```
Flag 2 = C:\Users\ethan\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite
```

---

## 5. Flag 3 — Lateral movement and how control was maintained

### 5.1 Evidence of lateral movement: RDP bitmap cache

`C:\Users\ethan\AppData\Local\Microsoft\Terminal Server Client\Cache\Cache0000.bin` and `Cache0001.bin` use the `RDP8bmp` format. The layout is a 12-byte file header, then repeated tiles: an 8-byte key, `u16 width`, `u16 height`, then `w*h*4` bytes of BGRA.

```python
d = open('Cache0000.bin', 'rb').read(); off = 12
while off + 12 <= len(d):
    w, h = struct.unpack('<HH', d[off+8:off+12]); off += 12
    tile = Image.frombuffer('RGBA', (w, h), d[off:off+w*h*4], 'raw', 'BGRA', 0, 1)
    off += w * h * 4
```

The tiles (1,185 + 1,832) show the remote desktop. The attacker copies `svchosts.exe` into `C:\Users\Public\Documents`, runs it with a UAC prompt, and later views `C:\Users\admin\svchosts\` holding `svchosts.exe`, `loadconf.zip` and `loadconf\loadconf.exe`.

![RDP bitmap cache tiles: copying svchosts.exe and the UAC prompt](images/rdp_bitmap_cache_tiles.png)

### 5.2 The payload: `svchosts.exe` is PySilon, a Discord RAT

`C:\Users\Public\Documents\svchosts.exe` (30,021,832 bytes, MD5 `143cc5bef8f078701175fb0f697f442c`) is a PyInstaller one-file build for Python 3.13. Parsing the CArchive TOC statically (cookie `MEI\x0c\x0b\x0a\x0b\x0e`) gives these scripts: `source_prepared`, `discord_token_grabber`, `passwords_grabber` and `get_cookies`.

`marshal.loads` plus `dis` on `source_prepared` (with nothing executed) exposes the **PySilon** configuration:

```
software_registry_name   = 'svchosts'      # HKCU\...\Run persistence
software_directory_name  = 'svchosts'      # C:\Users\<user>\svchosts\
software_executable_name = 'svchosts.exe'
guild_id                 = 1375109528554573824
bot token                = base64(reversed string) -> "MTM3NTEx…" (redacted)
```

The C2 is a Discord guild, with one set of channels (`#info`, `#main`, `#spam`, `#file-related`, `#recordings`) per infected PC session.

### 5.3 Following the C2 into Chrome

`ethan`'s Chrome **History** shows the attacker driving the RAT from the compromised host:

```
12:46:42  https://discord.com/login
12:47:13  discord.com/channels/1375109528554573824/1377976711836205216   #info  | LYM's Server
12:55:58  discord.com/channels/1375109528554573824/1377992093410005004   #info  | LYM's Server
12:56:20  discord.com/channels/1375109528554573824/1377992098552217751   #file-related
```

The guild ID matches the RAT's `guild_id`.

Parsing the Chrome **blockfile cache** (`Cache_Data`: `data_1` entry records, then streams in `data_N` / `f_xxxxxx`, decoded from gzip or brotli) recovers two kinds of data:

- `GET /api/v9/channels/1377976711836205216/messages`: the bot's `systeminfo` check-in from **DESKTOP-0PCH4U9 / 192.168.72.128**.
- `media.discordapp.net/attachments/…/ss.png`: the RAT's screenshots, cached as lossless WebP.

The screenshot in `#file-related` (message `1377995881894252544`, Discord timestamp 13:03:40 UTC) shows the ransom note open in Notepad on the remote host. The attacker has deliberately highlighted the line **`Flag3 : APT-213's Bitcoin Wallet Address`**:

![Ransom note screenshot pulled from Chrome's cache](images/discord_ss_ransom_note.png)

![Remote C:\Users\admin\svchosts folder](images/discord_ss_remote_folder.png)

Reading the address at 10× zoom: `uJhWtXAo8t3FA9xz5LqM7d91jRQc1KpXvZ`. Every character is in the Bitcoin base58 alphabet, which excludes `0`, `O`, `I` and `l`. That confirms the ambiguous glyphs are `o` and `1`.

The USN journal also shows how `loadconf` reached the remote host. `loadconf.exe` was created at 12:52:24 and deleted 6 s later. `loadconf.zip` existed from 12:52:42 to 12:53:25 in `C:\Users\Public\Documents`, which is the window in which it was uploaded through the RAT's `#file-related` channel.

```
Flag 3 = uJhWtXAo8t3FA9xz5LqM7d91jRQc1KpXvZ
```

---

## 6. Flag 4 — Persistence backdoor

**Prefetch** `DLL_LOADER.EXE-C4DDFB99.pf` (MAM-compressed; decompressed with `dissect.util`):

- Executable: `\USERS\PUBLIC\DOCUMENTS\DLL_LOADER.EXE`
- Runs: 12:59:17, 12:59:36 and 13:00:28 UTC
- Loaded modules include `VCRUNTIME140_1.DLL`, `MSVCP140.DLL` and **`\WINDOWS\SYSTEM32\WLBSCTRL.DLL`**

The **System.evtx** event 26 application popups and the **`$UsnJrnl`** reconstruct the install:

```
12:59:07  CREATE  Public\Documents\dll_loader.exe     (Amcache: 41,472 B, SHA1 d8ef87d1…, linked 2025-05-16)
12:59:17  popup   "dll_loader.exe - VCRUNTIME140.dll / VCRUNTIME140_1.dll / MSVCP140.dll was not found"
12:59:23  CREATE  Public\Documents\vc_redist.x64.exe  -> VC++ 2015 runtime installed
12:59:36  popup   "VCRUNTIME140_1.dll was not found"   (the 2015 redist doesn't ship it)
13:00:18  CREATE  vcruntime140_1.dll -> moved into System32 at 13:00:22
13:00:28  CREATE  System32\wlbsctrl.dll
13:00:28  SYSTEM\ControlSet001\Services\IKEEXT written: Start = 2 (auto; the Win10 default is 3)
13:00:31  CREATE  C:\log.log  ("Nice Try!!")
13:00:36  DELETE  dll_loader.exe, vc_redist.x64.exe
```

`wlbsctrl.dll` is not a stock Windows 10 file. The **IKEEXT** service (svchost, LocalSystem) tries to load it at start-up, which makes it a well-known **DLL-hijack persistence** that runs as SYSTEM on every boot. With IKEEXT switched to auto-start, the planted DLL loads on every boot.

The file is **timestomped**:

```
istat 107430
$STANDARD_INFORMATION  Created/Modified: 2019-12-07 09:09:47   (faked to match OS install files)
$FILE_NAME             Created:          2025-05-30 13:00:28   (real)
```

Its strings show the payload is a benign stand-in: it writes `Nice Try!!` to `C:\log.log`. That is also why the root-level `C:\log.log` is a decoy for anyone who starts there.

`dll_loader.exe` and `loadconf.exe` were deleted and their clusters reused, and carving the full disk does not recover them. The persistence file that survives is the DLL.

```
md5(wlbsctrl.dll) = f4894be684e7b0e03b47ee0171dfe028
Flag 4 = F4894BE684E7B0E03B47EE0171DFE028
```

---

## 7. Final flag

```python
import hashlib
s = r"2025/05/30_05:42:17_C:\Users\ethan\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite_uJhWtXAo8t3FA9xz5LqM7d91jRQc1KpXvZ_F4894BE684E7B0E03B47EE0171DFE028"
print("acsc{" + hashlib.md5(s.encode()).hexdigest().upper() + "}")
# acsc{6E0A09ED3144A157D2870299B8C8DB1D}
```

---

## 8. Pitfalls

- **`C:\log.log`** ("Nice Try!!") is bait. It is the output of the backdoor DLL, not a log of the attack.
- **Time tampering.** At 13:02 the attacker disabled NTP (`W32Time\Parameters\Type = NoSync`) and moved the clock +4 h (4616 by `ethan` via `SystemSettingsAdminFlows.exe`). Everything after 13:02:52 is shifted by +4 h. Initial access happened earlier and is unaffected. Discord snowflake IDs give an independent real-UTC reference: the flag screenshot's message ID decodes to 13:03:40 UTC, matching its Chrome cache entry.
- **12:41:04 vs 12:42:17.** The first 4624/1149 from the attacker IP is the brute-forcer, not the attacker's session.
- **Compressed E01.** A raw grep of the `.E01` silently misses most strings, so stream-decompress first.
- **The flag3 string isn't on disk as text.** It exists only inside a screenshot that was cached as a Discord WebP attachment.

---

## 9. Indicators

| Type | Value |
|---|---|
| Attacker IP | `213.180.180.154` |
| Attacker workstation | `DESKTOP-JNFN8UK` |
| Compromised accounts | `DESKTOP-OKG4OR5\ethan` (brute-forced), `DESKTOP-0PCH4U9\admin` (from Sticky Notes) |
| Lateral target | `192.168.72.128` / `DESKTOP-0PCH4U9` |
| Discord C2 | guild `1375109528554573824` ("LYM's Server"), bot `1375110142600941650` |
| `svchosts.exe` (PySilon) | MD5 `143cc5bef8f078701175fb0f697f442c`, SHA1 `e0eb92a83220566ee1f81494b0f9cfcb360b7a08` |
| `wlbsctrl.dll` (IKEEXT hijack) | MD5 `f4894be684e7b0e03b47ee0171dfe028`, SHA1 `5519159e270c2f08cd573a5257ab1cf11cc6854a` |
| `dll_loader.exe` (deleted) | SHA1 `d8ef87d16a2b0a9115c54c332c63e1164e4a9b7c` (Amcache), 41,472 B |
| `NetBScanner.exe` | MD5 `ff6ab174de694c751fe456fe93dadb36` (NirSoft) |
| Ransom wallet | `uJhWtXAo8t3FA9xz5LqM7d91jRQc1KpXvZ`, contact `ACSC2025@tmp.com` |
