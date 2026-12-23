# LessClucked

Free threat intelligence. No premium walls.

A small hobby project that collects free public blocklists in one place.
It downloads them, cleans them, removes duplicates and remembers who listed what and when.

It is not a replacement for a paid threat feed. It is only as good as the free sources behind it.

## Get the lists

[![Update lists](https://github.com/caffinatedchicken/LessClucked/actions/workflows/update.yml/badge.svg)](https://github.com/caffinatedchicken/LessClucked/actions/workflows/update.yml)

Free, no account. Copy an address into uBlock Origin, AdGuard, Pi-hole or anything else that takes a list of domains.
GitHub rebuilds them every six hours, at the same address, so your program can fetch the new version by itself.
Each file asks to be fetched every 6 hours (threats) or 24 hours (the rest). uBlock Origin follows that; other
programs may have a setting of their own. The date is at the top of each file.

| Stops | Address |
|---|---|
| **Scams and phishing** (start here) | [`threats-domains.open.txt`](https://raw.githubusercontent.com/caffinatedchicken/LessClucked/lists/threats-domains.open.txt) |
| **Nordic scams**, such as fake parcel messages | [`threats-domains.dandelicence.txt`](https://raw.githubusercontent.com/caffinatedchicken/LessClucked/lists/threats-domains.dandelicence.txt) |
| **More threats**, for non-commercial use | [`threats-domains.noncommercial.txt`](https://raw.githubusercontent.com/caffinatedchicken/LessClucked/lists/threats-domains.noncommercial.txt) |
| **Ads and tracking**. May break a few sites | [`privacy-domains.gpl3.txt`](https://raw.githubusercontent.com/caffinatedchicken/LessClucked/lists/privacy-domains.gpl3.txt) |
| **What Windows, phones, TVs and apps report home**. For DNS blockers | [`telemetry-domains.gpl3.txt`](https://raw.githubusercontent.com/caffinatedchicken/LessClucked/lists/telemetry-domains.gpl3.txt) |

Everything, including hosts files, checksums and the history database: [the `lists` branch](../../tree/lists).
It is replaced on every update instead of growing, so the project stays small to copy.

## Run it yourself

Needs Go 1.25+ and a C compiler (gcc), because SQLite is built in.

    go build -o lessclucked .
    ./lessclucked update
    ./lessclucked build
    ./lessclucked why example.com

On Windows, `run.bat` does the first two in one go.

Your lists land in `dist/local`. They may include sources you can use but not share.

## About the files

GitHub Actions updates the [`lists`](../../tree/lists) branch every six hours, using only sources
whose terms allow redistribution. Each source is still downloaded no more often than its own interval.

| File | What | Use |
|---|---|---|
| `threats-domains.*` | Phishing, malware, spyware, scams | DNS or hosts blocking |
| `privacy-domains.*` | Ads and tracking | DNS or hosts blocking |
| `telemetry-domains.*` | What Windows, phones, TVs and apps report home. May limit features | DNS blocking |

The middle part of a file name is the licence group. Sources whose terms conflict never share a file.
`.txt` is one entry per line, `.hosts` is a hosts file, `.nft` (local IP lists) defines nftables sets.
`manifest.json` lists sources, licences and counts, and `checksums.sha256` has the hashes.

## Adding a source

Add a block to `sources.yaml`. Formats: `hosts`, `plain`, `adblock`, `spamhaus-json`, `dshield`.
Use `trial: true` to record a new source for a while before trusting it.
Keep `publish: false` until you have read its terms.

## Finding what is missing

    ./lessclucked gaps samsung

This compares our lists with the sources marked `trial: true`. The result is a list of candidates, not proof.
Once we know what a domain does, it can go in [bawk.txt](bawk.txt), with the reason next to it.

`./lessclucked overlap` shows how much each source adds that nobody else has, and when it last changed.

## How it protects you

- Private, reserved and huge IP ranges are rejected. `allowlist.txt` always wins. It covers updates, antivirus,
  certificates and Danish essentials, and `build` tells you when a source tried to block one of them.
- An empty, tiny or suddenly doubled update is quarantined, and the last good version stays.
  After checking it, accept it with `update --accept NAME`.
- Sources that stop responding, or have not changed in months, are dropped from the lists.
- Adblock rules that cannot be expressed as a whole domain are skipped, not guessed.

## What it cannot do

- It has no sensors of its own. It cannot be faster than its sources or see targeted attacks.
- It cannot tell whether an entry is truly malicious, only who said so and since when.
- "Not listed" does not mean safe.

## Status

v0.3.3, experimental. Changes are in [CHANGELOG.md](CHANGELOG.md). Planned: more verified sources, a statistics page.

## Licence

The program is GPL-3.0. **The lists are not**: each keeps the terms of its sources,
written at the top of every file and in [SOURCES.md](SOURCES.md).

---

*No wallets were harmed in the making of this blocklist.* ([NFO](LESSCLUCKED.NFO))

Part of the BAWK Collective. WE ARE THE BAWK.
