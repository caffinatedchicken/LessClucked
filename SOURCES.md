# Sources

Terms were read on 2026-12-23. This is a hobby project's reading of them, not legal advice.

| Source | Kind | Public? | Terms |
|---|---|---|---|
| [BAWK list](bawk.txt) | Ads and telemetry others miss | Yes | Ours, GPL-3.0 |
| [someonewhocares](https://someonewhocares.org/hosts/) | Domains | Yes | Non-commercial redistribution, keep URL and attribution |
| [EasyPrivacy](https://easylist.to/pages/licence.html) | Tracking domains | Yes | GPL-3.0+ or CC BY-SA 3.0+, credit "The EasyList authors" |
| [EasyList](https://easylist.to/pages/licence.html) | Ad domains | Yes | Same as EasyPrivacy |
| [AdGuard](https://github.com/AdguardTeam/AdguardFilters) | Ad and tracking servers | Yes | GPL-3.0 |
| [Nordic filters](https://github.com/DandelionSprout/adfilt) | Nordic scams and ads | Yes | Dandelicence 1.4: free use, keep a link to the licence |
| [HaGeZi native trackers](https://github.com/hagezi/dns-blocklists) | What devices and apps report home | Yes | GPL-3.0 |
| [CERT Polska](https://cert.pl/en/warning-list/) | Phishing and fraud domains | Yes | Any purpose, no warranty, do not imply endorsement |
| [Spamhaus DROP](https://www.spamhaus.org/drop/terms/) | IP ranges | No | Free to use, no redistribution licence stated |
| [DShield](https://isc.sans.edu/feeds_doc.html) | IP ranges | No | Conflicting statements: attribution and no resale, or CC BY-NC-SA. Ask first |
| [StevenBlack](https://github.com/StevenBlack/hosts) | Merged hosts file | No | Comparison only |
| [blocklist.de](https://www.blocklist.de/en/index.html) | Attacking IPs | No | Not checked yet |

## Notes

- someonewhocares: its robots.txt asks crawlers to avoid several `/hosts` paths. Ask Dan Pollock
  whether a daily download by this project is fine, and which address he prefers.
- someonewhocares is split by its own headings. Shock sites, wiki spam, crypto, Windows 10 and the
  shortcut examples are left out.
- EasyList, EasyPrivacy and AdGuard share one public file, under GPL-3.0.
- The Nordic list blocks many fake parcel, streaming and shop sites aimed at Nordic users. Most of its
  other rules are page-specific, so use it directly in an ad blocker for the full effect.

## Not used

- URLhaus is off: abuse.ch has required a personal key for downloads since 21 October 2026.
- PhishTank: its terms link to Cisco's general terms, which do not clearly allow this. It also lists full
  URLs, and blocking the whole domain would hit innocent sites.
- OpenPhish: redistribution and derived lists need written permission.
- HaGeZi's main lists and OISD draw on many of the same sources, so they would count the same evidence twice.
  HaGeZi's native tracker lists are used: they cover what our other sources miss.
- Block List Project: no changes found after 20 July 2026, and it draws on HaGeZi and others.
- IPsum counts how many other lists an IP is on, so it is not an independent source.
- Feodo Tracker: its datasets are currently empty after successful takedowns.
