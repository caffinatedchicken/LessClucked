# Changelog

## Unreleased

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
