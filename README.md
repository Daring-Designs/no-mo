# No-Mo

A free Mac app that shows whether Mosyle manages a Mac and what its software is doing: the MDM agent, the
security tools, and LeeryAI, the engine behind Mosyle's Automated Zero Trust.

It only reads. It does not stop, change or remove anything, and it sends nothing anywhere.

## Why

In most of the United States, an employer or school can put monitoring software on a Mac it owns without
telling the person who uses it, and that person never gets to see what was collected. No-Mo can't show you
the data, but it can show you the software: what is installed, what it is permitted to do and where it sends
things.

## What it checks

| Section | Source |
| --- | --- |
| Device management | `profiles status -type enrollment` |
| Configuration profiles | `profiles list` (this user's profiles; device profiles need sudo) |
| Installed files | Applications, Application Support, PrivilegedHelperTools, Preferences, Managed Preferences |
| Background items | launch daemons and agents |
| System extensions | `systemextensionsctl list` (Endpoint Security, Network Extension) |
| Running right now | `ps`: CPU, memory, uptime |
| Network | `nettop` byte totals and destination addresses per process |
| Privacy permissions | the TCC databases and MDM-granted overrides (needs Full Disk Access) |
| Recent activity | the last 3 minutes of the system log for those processes |
| Who signed it | `codesign` authority and team ID |

## Limits

- Matching is by name (`mosyle`, `leeryai`), by Mosyle's code-signing team ID (`K956F76N8S`) and by the
  management server's host name. The patterns in `Sources/NoMo/Indicators.swift` were checked against
  a report from one Mosyle-managed Mac. Other Mosyle products and versions may differ.
- Whether Automated Zero Trust is switched on is a setting in the organisation's Mosyle console. It cannot
  be read from the Mac; the app reports whether Mosyle has the access the feature needs.
- It shows where data goes and how much, never what is in it.
- The management server is read from `profiles status -type enrollment`. If macOS leaves that line out, only
  an administrator can see it (`sudo profiles show -type enrollment`), and a managed Mac with no name match
  is reported as "can't tell", not as clear.
- Mosyle's managed settings files are encrypted, so the report says they exist and nothing more.
- Other preference files show setting names with their switches and dates. Numbers and text are left out because
  they can hold account or device identifiers.
- Not affiliated with, endorsed by or connected to Mosyle. Mosyle and LeeryAI are trademarks of Mosyle
  Corporation.

## Site

`site/` is the Astro site (Cloudflare Pages project `no-mo`): `cd site && npm install && npm run deploy`.

## Build

```sh
swift build                 # debug binary at .build/debug/NoMo
scripts/build-app.sh        # dist/No-Mo.app, universal, signed
```

## Licence

MIT. See `LICENSE`.

## Command line

```sh
NoMo --text              # print the report
NoMo --json              # print it as JSON
NoMo --match tailscale   # run the same scan against other software, to test the scanner
```
