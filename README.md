# fmcheck

A read-only auditor for FileMaker Server hosts. Point it at servers you run
and it reports patch level, which web interfaces are exposed, whether any
hosted file allows guest/anonymous access, and TLS certificate expiry.

Written in response to the September 2026 FileMaker Server advisories and the
late-October 2026 wave of attacks against FileMaker hosts that chained weak
security practices (default admin passwords, guest access left on for
WebDirect / OData / Data API) with unpatched servers.

## What it checks, per host

- **Version vs. patched release.** Reads the running version from the
  unauthenticated Data API `productInfo` endpoint and compares it to the
  minimum fixed release for that version line.
- **Database inventory over the Data API.** Lists every hosted file that has
  the Data API (`fmrest`) privilege enabled — i.e. what is actually reachable
  over REST.
- **Guest / anonymous access.** For each exposed file, attempts an anonymous
  session over the Data API and an anonymous read over OData. A success means
  the file's `[Guest]` account is enabled for that interface. When OData
  answers without credentials, it also lists the exposed entity sets and
  probes one of them for a single row, to show whether actual records — not
  just the schema — are readable.
- **WebDirect guest enumeration.** Sends the same `POST /fmi/webd?api=login_list`
  that the "Sign In as Guest" button triggers. If the server returns the
  home-page listing without credentials, the hosted file names are exposed
  pre-auth, and the script prints them.
- **Interface exposure.** Reports whether OData, XML Custom Web Publishing,
  WebDirect, and the Admin Console answer from where the script is run. The
  Admin Console is checked both at `/admin-console/` on 443 and on port 16000 —
  blocking the port does not block the 443 path.
- **CVE-2026-86934 bypass probe.** Sends `/fmi/xml/fmresultset.xml?-dbnames`
  once plainly and once with the forged `X-FMI-PE-ExtendedPrivilege: 1` header.
  If the header turns a blocked response (error 959, "XML publishing disabled")
  into a successful listing, the server is **vulnerable** and the script says
  so and prints the leaked database names. The probe is read-only — `-dbnames`
  only, never a `-new`/`-edit`/`-delete` grammar — and after you add a WAF/proxy
  rule to strip the header, the same check confirms the mitigation works.
- **Server info & posture (`/fmws/serverinfo`).** This endpoint answers without
  credentials (FileMaker Pro needs it pre-login), so it being open is normal —
  but it reports the server version even when `productInfo` withholds it (used
  as the patch-level fallback), and exposes posture flags the script flags when
  risky: `RequiresDBPasswords=false` (files hosted **without a password** —
  unsecured files) and `DenyGuestAndAutoLogin=false` (guest/auto-login
  permitted at the server). For each, the script prints the server-side fix
  (`fmsadmin set serverconfig securefilesonly=true` /
  `fmsadmin set serverprefs DenyGuestAndAutoLogin=true`). `AcceptUnencrypted=true`
  is reported as INFO for review, not a hard finding.
- **OttoFMS exposure.** Checks whether the OttoFMS console/API is reachable at
  `/otto/` on 443 or on its default `:3030` console port. OttoFMS manages the
  whole server, so it should never face the public internet.
- **Admin API exposure.** Checks the FileMaker Server Admin API at
  `/fmi/admin/api/v2/`. It is auth-gated but should still be IP-restricted.
- **Plain HTTP (:80).** Reports whether port 80 is open and whether it cleanly
  redirects to HTTPS or serves content off-TLS.
- **TLS certificate expiry.** Flags certs expiring within 30 days.

> **Vantage point.** "Reachable" means reachable from the machine running the
> script. On a server that allow-lists your IP, the Admin Console, OttoFMS and
> Admin API checks will report reachable even though they are restricted — that
> is expected, not a finding. To judge true public exposure, run fmcheck from
> an IP that is *not* allow-listed (a cloud host or a phone hotspot).

## What it does NOT do

It is defensive and non-destructive. It writes nothing and guesses no
passwords. It reads at most one record, and only to confirm an OData endpoint
that already answered without credentials, with field values never printed.
The one piece of exploit-shaped traffic it sends is the CVE-2026-86934 bypass
header, and only with a read-only `-dbnames` request — never a `-new`/`-edit`/
`-delete` grammar — to confirm whether a server is vulnerable. Run it only
against servers you own or are authorized to test. Some things can only be
seen from inside the Admin Console
and are **not** covered here: admin password strength, account/privilege-set
review, and whether passwords are stored in fields. Those are left to a manual
checklist.

## Requirements

`bash`, `curl`, and `openssl` — present by default on macOS and most Linux.

## Usage

```
./fmcheck.sh                    # interactive: prompts for one host at a time
./fmcheck.sh hosts.txt          # one hostname per line in hosts.txt
./fmcheck.sh host1 host2 ...    # hostnames as arguments
./fmcheck.sh --help
```

Hostnames only, no scheme (e.g. `fms.example.com`). In `hosts.txt`, blank
lines and `#` comments are ignored.

Output is tagged `[OK]` / `[INFO]` / `[WARN]`. `[WARN]` lines need review;
`[INFO]` means a service is reachable — confirm that it is intended.

## Advisory reference

| Fixed in | CVEs | Notes |
|----------|------|-------|
| 26.0.3 | CVE-2026-86934, -86930, -86926 | XML WPE auth bypass (`X-FMI-PE-ExtendedPrivilege` header) — **CISA KEV, actively exploited since late Nov 2026**; WebDirect thumbnail out-of-bounds read; crafted `.fmp12` heap overflow → possible RCE |
| 26.0.1 | CVE-2026-43752 | Authenticated admin file-upload RCE |
| 22.0.4 / 21.1.7 | CVE-2025-46295 | Critical text-substitution RCE (CVSS 9.8) |
| 20.3.2 | CVE-2024-27794 | WebDirect login reflected XSS |

The September 2026 fixes are confirmed only in 26.0.3. On older lines, patch
to the line minimum above and confirm backport status with Claris.

## Scope / authorized use

Run this only against servers you own or are explicitly authorized to test.
Pointing it at third-party hosts sends unsolicited login attempts and may be
treated as unauthorized access.

## Changelog

- **1.7.3** (2026-12-27) — `serverinfo` WARNs name the recommended config and print the `fmsadmin` fix; `AcceptUnencrypted` dropped to INFO; a `403` on `/fmi/xml/` reads as "blocked at the edge."
- **1.7.2** (2026-12-27) — Added `/fmws/serverinfo`: unauthenticated server version (patch-level fallback when `productInfo` withholds it) plus posture flags — `RequiresDBPasswords` (unsecured files), `DenyGuestAndAutoLogin`, `AcceptUnencrypted`.
- **1.7.1** (2026-12-23) — Accuracy: WPE 5xx reported as a backend error (not "withholding version"); XML bypass probe reports **inconclusive** without a clean FileMaker error; admin/Otto/API reachability reworded as reachable-from-here with an allow-listed-vantage note.
- **1.7.0** (2026-12-23) — Active CVE-2026-86934 probe (`X-FMI-PE-ExtendedPrivilege` auth-bypass), read-only via `-dbnames`; flags vulnerable servers and confirms header-strip mitigations.
- **1.6.0** (2026-12-23) — OttoFMS console/API (`/otto/` + `:3030`), FMS Admin API (`/fmi/admin/api/v2/`), and plain-HTTP `:80` exposure checks.
- **1.5.0** (2026-11-04) — WebDirect guest enumeration via `POST ?api=login_list`.
- **1.4.0** (2026-11-04) — Admin Console checked on 443 `/admin-console/` and :16000.
- **1.3.0** (2026-10-26) — OData entity-set capture and one-row probe; clearer version-withheld message.
- **1.2.0** (2026-10-26) — Interactive mode (one host at a time).
- **1.1.0** (2026-10-26) — Data API inventory and guest checks (Data API & OData).
- **1.0.0** (2026-10-26) — Version/patch-level check, interface exposure, TLS expiry.

## License

MIT.
