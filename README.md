<div align="center">

<img src="assets/logo.png" alt="WindBro logo" width="96">

# WindBro

**A lightweight Windscribe HTTPS-proxy client for Windows, macOS, Linux and Android,<br>built for restrictive and filtered networks.**

[![Release](https://img.shields.io/github/v/release/AicomputerAr/windbro?style=flat-square)](https://github.com/AicomputerAr/windbro/releases/latest)
[![Build](https://img.shields.io/github/actions/workflow/status/AicomputerAr/windbro/release.yml?style=flat-square)](https://github.com/AicomputerAr/windbro/actions)
[![Downloads](https://img.shields.io/github/downloads/AicomputerAr/windbro/total?style=flat-square)](https://github.com/AicomputerAr/windbro/releases)
[![License](https://img.shields.io/github/license/AicomputerAr/windbro?style=flat-square)](LICENSE)

[Download](#download) · [Features](#features) · [Restrictive networks](#restrictive-networks) · [Build](#build-from-source) · [Credits](#credits)

</div>

---

## Screenshots

<div align="center">

| Home | Servers | Accounts | Settings |
|:---:|:---:|:---:|:---:|
| <img src="docs/screenshots/home.png" width="200"> | <img src="docs/screenshots/servers.png" width="200"> | <img src="docs/screenshots/accounts.png" width="200"> | <img src="docs/screenshots/settings.png" width="200"> |

<sub>Desktop app with demo data.</sub>

</div>

## Features

- **Whole-device tunnel** over HTTPS (port 443), powered by [sing-box](https://github.com/SagerNet/sing-box)
- **Built for filtered networks**: encrypted DNS and automatic TLS fragmentation
- **Multiple accounts** with saved sessions and one-tap switching
- **Real data usage** as reported by Windscribe, with a low-data warning
- **Server list with ping**, search, and automatic failover
- **One-click updates** from GitHub Releases, verified with SHA-256
- **Light and dark themes**, small and fast interface

## Download

Get the file for your system from the [latest release](https://github.com/AicomputerAr/windbro/releases/latest).

| System | File | First launch |
|---|---|---|
| Windows 10/11 (64-bit) | `WindBro-windows-x64.exe` | SmartScreen: *More info* → *Run anyway*, then approve the admin prompt |
| macOS (Apple Silicon) | `WindBro-macos-arm64.zip` | Move to Applications, then allow it under *Privacy & Security* |
| macOS (Intel) | `WindBro-macos-x64.zip` | Same as above |
| Linux (x64) | `WindBro-linux-x64.tar.gz` | `tar -xzf`, `chmod +x WindBro`, run. Needs `pkexec` |
| Android 7+ (most phones) | `WindBro-android-arm64-v8a.apk` | Allow installing from this source |
| Android (older 32-bit) | `WindBro-android-armeabi-v7a.apk` | Same as above |

`SHA256SUMS.txt` in every release lists the checksum of each file.

## Restrictive networks

Some mobile carriers answer DNS with false addresses or block connections by reading the server name
in the first TLS message. WindBro counters both:

| Mode | What it does |
|---|---|
| **Automatic** (default) | Finds a mode that gets traffic through and remembers it |
| Off | Plain TLS |
| Split TLS record | Cuts the server name across two TLS records |
| Split TCP packet | Cuts it across two TCP packets |
| Split both | Combines the two |

This cannot get around a carrier that blocks the server's IP address or allows only an approved list of
destinations. On desktop, **Settings → Network test** shows where the connection stops.

## Automatic protocol selection

On the first connection the app tests HTTPS proxy, WireGuard, OpenVPN UDP, OpenVPN TCP, Stealth,
WStunnel and IKEv2 on the four locations with the lowest ping, loading YouTube through each, and keeps the fastest
on average. The choice is saved until you press **Settings → Test again** (worth doing after moving to a
different network). The test takes about 1–3 minutes and roughly 40 MB.

IKEv2 uses the client built into the system: Windows, and Android 11 or newer (Android asks once for
permission to set up the VPN). It is not available on macOS or Linux.

## Updates

The app checks the latest GitHub release at start and every six hours. Press **Update**: desktop apps
replace themselves and restart; Android shows its standard install confirmation.

## Limitations

- With the HTTPS proxy protocol only TCP is carried, so most games and voice calls will not work.
- On Android, Stealth and WStunnel need the app to stay in the recent apps list.
- On macOS and Linux each connection asks for your administrator password.
- The builds are not signed with a Microsoft or Apple certificate.
- The tray icon and Windscribe app tools are Windows only.
- On macOS and Linux saved sessions are protected by file permissions only.

## Build from source

```bash
git clone https://github.com/AicomputerAr/windbro.git
cd windbro
pip install -r requirements.txt
python fetch_engine.py     # downloads sing-box and verifies it
python main.py
```

```bash
python -m unittest discover -s tests
```

Releases for all platforms are built by [`release.yml`](.github/workflows/release.yml) when a `v*` tag is
pushed. The Android app lives in [`mobile/`](mobile).

## Project layout

| Path | Contents |
|---|---|
| `ui.py`, `style.py` | Desktop interface (Flet) |
| `engine.py`, `config_builder.py` | sing-box process and configuration |
| `netfix.py` | Encrypted DNS and TLS fragmentation |
| `updater.py` | Self-update |
| `windscribe_api.py` | Windscribe client API |
| `mobile/` | Android app (Flutter) |
| `tests/` | Unit tests |

## Inspiration

The idea behind this project was inspired by **[PROJECT NAME](https://github.com/rasool-mrr/windbro)**.

## Credits

- [acylicide/access](https://github.com/acylicide/access): design and ported logic (GPL-3.0-or-later)
- ARM (Account Record Manager) by Rasool: account list and app tools (MIT)
- [sing-box](https://github.com/SagerNet/sing-box) and [Flet](https://github.com/flet-dev/flet)

Full list in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

## Disclaimer

WindBro is an independent project, not affiliated with or endorsed by Windscribe or sing-box. It uses
Windscribe's private client API with your own account, so it may stop working if that API changes, and
Windscribe's terms of service may restrict it, including holding several free accounts. Follow the laws
that apply to you. No warranty.

## License

See [LICENSE](LICENSE). Parts ported from other projects keep their own licenses.
