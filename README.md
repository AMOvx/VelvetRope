<p align="center">
  <img src="assets/banner.svg" alt="VelvetRope: only the apps on your list get internet" width="100%">
</p>

<p align="center">
  <a href="https://github.com/AMOvx/VelvetRope/releases"><img alt="Download" src="https://img.shields.io/badge/download-VelvetRope__Setup.exe-c42b49?style=flat-square"></a>
  <img alt="Windows 10 and 11" src="https://img.shields.io/badge/Windows-10%20%7C%2011-2a212d?style=flat-square">
  <img alt="Rust" src="https://img.shields.io/badge/built%20with-Rust-e7b85c?style=flat-square">
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-3ddc84?style=flat-square"></a>
</p>

**VelvetRope** keeps your whole PC offline except the programs you put on its list.
Allow only your game, and nothing else on the machine can touch the network:
no background updaters, no launchers downloading patches, no browser tabs eating your ping.
Allow two programs, and exactly those two get through. Turn it off and everything is back to normal.

## What it does

- **Allow-list blocking.** Pick any number of `.exe` files. Only they may use the internet, everything else is blocked (outbound and inbound, IPv4 and IPv6).
- **Easy picking.** Choose `.exe` files, pick from the programs running right now, or drop `.exe` files and shortcuts onto the window.
- **Per-program switches.** Turn an entry on or off without removing it. *Include its folder* also allows a program's helpers (launcher, crash reporter, anti-cheat shipped next to it).
- **VPNs, ping boosters and proxies keep working.** VelvetRope scans your network adapters every time it opens and keeps watching while blocking is on. It detects VPN tunnels such as OpenVPN, WireGuard, ZoogVPN and WARP, ping boosters such as ExitLag, and local proxies, and keeps them running. Your allowed programs keep their route, while programs you didn't allow still can't get through the tunnel.
- **Your real local network.** Printers, NAS, casting and your router stay reachable. That covers the standard private ranges, plus your adapters' actual subnets and gateways, even if your router uses an unusual range.
- **Name lookups keep working.** Windows' DNS and DHCP services are allowed only for what they need, so allowed programs can find their servers.
- **Clear status everywhere.** The window shows a rope that hooks across when blocking is on. The tray icon gets a green dot, and the tooltip says how many programs are allowed.
- **A proper Windows app.** It runs in the tray with a first-run choice for what closing the window does, and only one copy runs at a time. It can start with Windows through a scheduled task, with no UAC prompt at sign-in, and keeps a log file. It comes with a real installer and uninstaller.

## You can't get locked out

VelvetRope never edits your Windows Firewall settings. Its rules live in a **dynamic Windows Filtering Platform session**, and Windows deletes them automatically the moment that session ends.

| Situation | Result |
|---|---|
| You turn blocking off | Rules removed instantly |
| You quit VelvetRope | Rules removed instantly |
| VelvetRope crashes or is killed in Task Manager | Windows removes the rules for it |
| You uninstall | Rules removed, the app is stopped first |
| The PC restarts | Normal internet. Blocking only comes back if you turned on *Keep blocking after a restart* |

If anything ever feels stuck, use any of these:

- the tray menu → **Restore normal internet now**
- Start menu → **VelvetRope - Restore internet**
- `"C:\Program Files\VelvetRope\VelvetRope.exe" --restore`

All three stop VelvetRope, sweep any leftover filters and undo the firewall changes the old *Internet Controller* (v2) made.

## Install

1. Download `VelvetRope_Setup.exe` from [Releases](https://github.com/AMOvx/VelvetRope/releases) and run it.
2. Open VelvetRope, add your game, and press **Turn blocking on**.

You need Windows 10 or 11 (64-bit) and the Microsoft Edge WebView2 Runtime, which comes with Windows 11 and current Windows 10. VelvetRope needs administrator rights, because only administrators can change network filtering.

To uninstall, use *Settings → Apps → VelvetRope → Uninstall*.

## Tips

- **Game won't connect while blocking?** Add its launcher too (Steam, Battle.net, Epic, EA app) and its anti-cheat service, or tick *Include its folder*. Use **From running apps** while the game is open to see what it starts.
- **VPN or booster not detected?** Add its main `.exe` to the list with *Include its folder* ticked. Tell us its name in an issue so it can be detected automatically.
- **Want a full kill switch?** Turn blocking on with nothing switched on in the list: the whole PC goes offline except localhost (and your local network, if allowed).

## How it works

VelvetRope adds its own WFP sub-layer at the highest weight and filters connections at the ALE connect and receive/accept layers:

| Weight | Rule |
|---|---|
| 15 | allow localhost |
| 13 | allow local network (private ranges, your adapters' subnets and gateways) and detected VPN server endpoints |
| 12 | allow each program on your list (by its application ID) |
| 11 | allow core networking: DNS and DHCP for Windows' own services, inbound ICMP, IPv6 neighbour discovery, kernel-mode tunnel UDP while a VPN is up |
| 0 | block everything else (a hard block that lower layers can't override) |

The permits are *soft*: if Windows Firewall or another security product blocks one of your programs, that block still wins. VelvetRope can only take network access away, never grant extra.

Settings and the list are stored in `%LOCALAPPDATA%\VelvetRope\settings.json`. The log is in `%LOCALAPPDATA%\VelvetRope\logs\`.

## Build from source

You need Rust with the `x86_64-pc-windows-gnu` toolchain and [llvm-mingw](https://github.com/mstorsjo/llvm-mingw) on `PATH` (it provides `windres` and the linker; `.cargo/config.toml` points to a small wrapper in `build-support/`).

```bat
build.cmd
```

This runs the unit tests and builds the app, then `dist\VelvetRope_Setup.exe`. To run the tests alone from a normal (non-admin) terminal:

```bat
set VR_NO_MANIFEST=1 && cargo test
```

`VelvetRope.exe --test-lock <seconds> <program.exe>...` applies a temporary allow-list from an elevated prompt and exits afterwards. It's useful to check the blocking on your own machine.

## License

[MIT](LICENSE) © 2026 AMOx
