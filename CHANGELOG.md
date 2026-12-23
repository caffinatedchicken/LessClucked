# Changelog

## 0.3.3

- Lists now say how often they should be fetched. Without that, uBlock Origin only looked once a week.
- Lists have a readable name in ad blockers.
- Added an NFO file. Every proper release has one.

## 0.3.2

- Fixed: `xp.apple.com` was in `telemetry-domains` in 0.3.0 and 0.3.1, and in the public list for about 25 minutes. Apple lists it for software updates.
- Allowlist: system updates, antivirus updates, certificate checks and browser updates are now protected.
- Allowlist: a protected name also protects the domains above it. Before, blocking `example.com` could still take `update.example.com` with it.
- `build` and `manifest.json` show what the allowlist stopped, and which source wanted it blocked.

## 0.3.1

- `overlap` no longer lets a source on trial make the others look like copies. StevenBlack includes all of someonewhocares, which then wrongly showed as 0% unique.

## 0.3.0

- New list: `telemetry-domains`, with HaGeZi's native tracker lists for Windows, Apple, Samsung, Amazon, LG, Roku, Xiaomi, Huawei and TikTok. The BAWK list has moved here.
- New: `lessclucked overlap` shows what each source adds, and how old it is.
- BAWK list: Samsung AdHub, Dropbox, Firefox, Windows and Apple app telemetry. Windows diagnostic data may affect Xbox achievements.

## 0.2.0

- New: `bawk.txt`, our own small list of ad and telemetry domains that the other sources miss.
- New: `lessclucked gaps WORD` shows what sources on trial have and our lists do not.
- Allowlist: Danish public services, PostNord and DAO are protected. Facebook is no longer protected.

## 0.1.2

- Windows builds are made and tested by GitHub Actions, from the code in this repository.
- Safer handling of database and local file paths on Windows.

## 0.1.1

- Added EasyList, AdGuard, Dandelion Sprout's Nordic filters and CERT Polska.
- StevenBlack is fetched for comparison only.
- URLhaus is off, because it now needs a personal key.
- `run.bat` replaces `start.bat`.

## 0.1.0

- First version: fetch, check, store, build and `why`.
