# HXARK Sniffer

WoW Retail and Forever packet capture for Windows. Saves PKT files automatically.

[Discord](https://discord.gg/P9RWZQBQkZ) · [Downloads](https://github.com/HXARK/WOW-Sniffer-Forever-Retail/releases/latest)

Windows x64, IPv4. Latest validated builds:

- **Retail 12.1.7 — 71586**
- **Forever 1.60.1 — 71619**

## Use

1. Open the sniffer and wait for **Ready**.
2. Open WoW, log in and play.
3. Close WoW. Click **Open captures** to find the saved PKTs.

Capture requires Wireshark's `dumpcap` and Npcap. Use **Install capture support**
if needed and keep **Npcap** selected in the installer. Wireshark does not need
to stay open. Select `Wow.exe` if requested.

Retail and Forever are detected in the same Battle.net installation folder.
Open one game client at a time. You can leave the sniffer open between sessions.

**Forever:** recent builds send world data over UDP, which the sniffer does not
capture. If the app shows **Turn on TCP**, click it once and close WoW if it is open.
The app adds `userTCPSelection "1"` to Forever's `WTF\Config.wtf` and keeps a copy
as `Config.wtf.hxark-backup`. It never changes this file without your click, and
confirms the change after the next session that contains the world.
You can also type `/console userTCPSelection 1` in WoW chat and restart WoW.
To undo it, type `/console userTCPSelection 0`. Do not restore the whole copy: that
would also revert other settings you changed since. The app warns you when world
data is missing.

## Captures

Use **Change folder** before opening WoW to choose where files are saved.
Each session has its own folder under `dumps`. A session can produce several PKTs.
Filenames include the build and timestamp, with location names when recognized.

The default folder is `%LOCALAPPDATA%\HXARK\Sniffer`. Recovery data stays under
`captures`. Keep captures and recovery files private. Nothing is uploaded.

PKTs include timestamps, UTC offset, game locale and connection identifiers.
The adjacent `.pkt.capture.json` records the checksum, counts and capture status.
Interrupted captures and reported packet loss are flagged in the app.

If a recording ends early, the PKT is saved up to that moment and marked incomplete.
This covers a lost network adapter, low disk space, a capture limit, and closing the
sniffer or Windows during play. Recording then starts again by itself; restart WoW
to record everything. Losing an unused adapter does not stop the recording.

## Parsing

Parse PKTs separately with a parser that supports the captured build, such as
[TrinityCore WowPacketParser](https://github.com/TrinityCore/WowPacketParser).
The sniffer does not include a parser.

## Updates and limits

New WoW builds need validation. Download the updated EXE when support is added.
The app checks GitHub for a newer release and shows a **Download** button when one
is available. It does not update itself or send capture data.

Limits per session: 12 hours, 1 GiB of network data, 8 million packets, 256
connections and 8 network adapters. The app warns near these limits. IPv6 is not
captured; turn it off in WoW's network options if the app reports it.

## Build

Windows x64, Python 3.14 with Tcl/Tk:

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-build.txt
.\.venv\Scripts\python.exe scripts/build_sniffer_staff.py
```

Output: EXE, SHA-256 and build manifest in `dist`. To run from source:

```powershell
.\.venv\Scripts\python.exe scripts/sniffer_staff.py
```

## License

[MIT](LICENSE). Third-party notices: [NOTICE](NOTICE).
EXEs are not Authenticode signed. Use only on sessions you are authorized to capture.

By [HXARK](https://hxark.com). Not affiliated with Blizzard, Wireshark or Npcap.
