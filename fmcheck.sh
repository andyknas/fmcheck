#!/bin/bash
#
# fmcheck.sh v1.7.3 - read-only FileMaker Server exposure & patch-level auditor
# NRG Software, LLC
#
# Per host it checks:
#   - Running FileMaker Server version (unauthenticated Data API productInfo)
#     vs the minimum patched release for its version line.
#   - Database INVENTORY exposed over the Data API (fmrest privilege).
#   - GUEST / anonymous access per file, over the Data API AND OData.
#   - WebDirect: whether an anonymous "Sign In as Guest" (POST ?api=login_list)
#     returns the hosted-file list, and the file names if it does.
#   - XML CWP, incl. an ACTIVE probe for CVE-2026-86934: the
#     X-FMI-PE-ExtendedPrivilege auth-bypass, tested read-only via -dbnames.
#   - /fmws/serverinfo: unauthenticated server version (patch-level fallback)
#     and posture - unsecured files, guest/auto-login, unencrypted connections.
#   - OttoFMS console/API (/otto/ on 443 and the :3030 console) reachability.
#   - FileMaker Server Admin API (/fmi/admin/api/v2/) reachability.
#   - Plain HTTP (:80): whether it is open and whether it redirects to HTTPS.
#   - Which other web interfaces answer publicly (OData, XML CWP, Admin
#     Console on 443 and :16000).
#   - TLS certificate expiry.
#
# DEFENSIVE ONLY, on hosts YOU own: every request hits a metadata/version
# endpoint, attempts an anonymous login that is immediately logged out, or -
# ONLY when an OData endpoint already answered WITHOUT creds - reads at most
# one record to confirm the exposure (field values are never printed).
# Nothing is written and no credentials are guessed. The one exception to
# "no exploit traffic": to confirm CVE-2026-86934 it sends the bypass header
# X-FMI-PE-ExtendedPrivilege with a READ-ONLY -dbnames request (never a
# -new/-edit/-delete grammar). Run only on hosts you own or may test.
#
# Advisory context (versions this flags against):
#   26.0.3  fixes CVE-2026-86926 / -86930 / -86934 (Sep 2026 batch)
#           - 86934: XML WPE auth bypass via X-FMI-PE-ExtendedPrivilege header
#           - 86930: WebDirect thumbnail out-of-bounds read
#           - 86926: crafted .fmp12 heap overflow -> possible RCE
#   26.0.1  fixes CVE-2026-43752 (authed admin file-upload RCE)
#   22.0.4  fixes CVE-2025-46295 (critical text-substitution RCE, CVSS 9.8)
#   21.1.7  fixes CVE-2025-46295 on the 21.x line
#   20.3.2  fixes CVE-2024-27794 (WebDirect login reflected XSS)
#   NOTE: the Sep-2026 fixes are only *confirmed* in 26.0.3. On 22.x/21.x/20.x,
#   patch to the line minimum below AND confirm backport status with Claris.
#
# Changelog:
#   1.7.3 (2026-12-27) - serverinfo WARNs now name the recommended config and
#                        print the fmsadmin fix (securefilesonly / DenyGuestAnd-
#                        AutoLogin); AcceptUnencrypted dropped to INFO; a 403 on
#                        /fmi/xml/ now reads as "blocked at the edge".
#   1.7.2 (2026-12-27) - Added /fmws/serverinfo: unauthenticated server version
#                        (used as the patch-level fallback when productInfo
#                        withholds it) plus posture flags - RequiresDBPasswords
#                        (unsecured files), DenyGuestAndAutoLogin, AcceptUnencrypted.
#   1.7.1 (2026-12-23) - Accuracy: a 5xx from the WPE is reported as a backend
#                        error, not "withholding version"; the XML bypass probe
#                        says INCONCLUSIVE when it gets no clean FileMaker error;
#                        admin/Otto/API "reachable" reworded as reachable-from-
#                        here, with a banner noting the allow-listed vantage.
#   1.7.0 (2026-12-23) - Active CVE-2026-86934 probe: sends the bypass header
#                        X-FMI-PE-ExtendedPrivilege with a read-only -dbnames
#                        request; flags a server that returns data despite XML
#                        publishing being disabled (CISA KEV, actively exploited).
#   1.6.0 (2026-12-23) - OttoFMS console/API (/otto/ + :3030), FMS Admin API
#                        (/fmi/admin/api/v2/), and plain-HTTP :80 exposure checks.
#   1.5.0 (2026-11-04) - WebDirect guest enumeration via POST ?api=login_list.
#   1.4.0 (2026-11-04) - Admin Console checked on 443 /admin-console/ AND :16000
#                        (blocking the port does not block the 443 path).
#   1.3.0 (2026-10-26) - OData: capture exposed entity sets + one-row probe to
#                        show whether records (not just schema) are readable;
#                        clearer "version withheld" vs "not reachable" message.
#   1.2.0 (2026-10-26) - Interactive mode: prompt for one host at a time.
#   1.1.0 (2026-10-26) - Data API inventory + guest checks (Data API & OData).
#   1.0.0 (2026-10-26) - Version/patch-level check, interface exposure, TLS.
#
# Usage:
#   ./fmcheck.sh                     # interactive: prompts for one host at a time
#   ./fmcheck.sh hosts.txt           # one hostname per line in hosts.txt
#   ./fmcheck.sh host1 host2 ...      # hostnames as arguments
#   ./fmcheck.sh --help
#
# hosts.txt: one host per line; blank lines and #comments ignored.
# Hostname only, no scheme, e.g.   fms.redwallprints.com

VERSION="1.7.3"
TIMEOUT=10
ADMIN_PORT=16000
TMP="${TMPDIR:-/tmp}/fmcheck.$$"

cleanup() { rm -f "$TMP" "${TMP}.r"; }
trap cleanup EXIT

usage() {
  cat <<'EOF'
fmcheck.sh - read-only FileMaker Server exposure & patch-level auditor

Usage:
  ./fmcheck.sh                    interactive: prompts for one host at a time
  ./fmcheck.sh hosts.txt          one hostname per line in hosts.txt
  ./fmcheck.sh host1 host2 ...    hostnames as arguments
  ./fmcheck.sh --help

Checks per host: FMS version vs patched release, databases exposed over the
Data API, guest/anonymous access over Data API and OData, reachable web
interfaces, and TLS expiry. Read-only; runs only against hosts you own.
EOF
  exit 0
}

[ "$1" = "--help" ] || [ "$1" = "-h" ] && usage

# ver_ge A B -> 0 if A>=B else 1 (numeric dotted compare)
ver_ge() {
  awk -v a="$1" -v b="$2" 'BEGIN{
    n=split(a,A,"."); m=split(b,B,"."); k=(n>m)?n:m;
    for(i=1;i<=k;i++){ x=(i<=n)?A[i]+0:0; y=(i<=m)?B[i]+0:0;
      if(x>y){print 0;exit} if(x<y){print 1;exit} }
    print 0 }'
}

min_for_line() {
  case "$1" in
    26) echo "26.0.3" ;; 22) echo "22.0.4" ;;
    21) echo "21.1.7" ;; 20) echo "20.3.2" ;;
    *)  echo "" ;;
  esac
}

# version_verdict VERSION SOURCE -> print the patch-level Version line
version_verdict() {
  _VER="$1"; _SRC="$2"
  _MAJOR=$(echo "$_VER" | cut -d. -f1); _MIN=$(min_for_line "$_MAJOR")
  if [ -z "$_MIN" ]; then
    echo "  [WARN] Version    : $_VER ($_SRC) - unrecognized line $_MAJOR.x, verify against advisories"
  elif [ "$(ver_ge "$_VER" "$_MIN")" = "0" ]; then
    echo "  [OK]   Version    : $_VER ($_SRC) - >= $_MIN for the $_MAJOR.x line"
  else
    echo "  [WARN] Version    : $_VER ($_SRC) OUTDATED - minimum patched on $_MAJOR.x line is $_MIN"
    [ "$_MAJOR" = "26" ] && echo "         -> below 26.0.3: exposed to CVE-2026-86926/-86930/-86934"
    [ "$_MAJOR" != "26" ] && echo "         -> on $_MAJOR.x: patch to $_MIN; confirm Sep-2026 CVEs with Claris"
  fi
}

# urlencode spaces and a few common chars in a file name for use in a path
urlenc() { echo "$1" | sed 's/%/%25/g; s/ /%20/g; s/#/%23/g; s/?/%3F/g; s/&/%26/g'; }

# GET code only
code_get() { curl -sk -o /dev/null -w '%{http_code}' --max-time "$TIMEOUT" "$1" 2>/dev/null; }
reachable() { [ "$1" != "000" ] && [ -n "$1" ]; }
# admin_hit CODE -> true if an admin-console path responded as present
#                   (reachable, and not a 404 "path not found")
admin_hit() { [ -n "$1" ] && [ "$1" != "000" ] && [ "$1" != "404" ]; }
# fivexx CODE -> true for a 5xx (gateway/backend error, e.g. WPE down)
fivexx() { case "$1" in 5[0-9][0-9]) return 0 ;; *) return 1 ;; esac; }

# audit_host HOST  -> run every check against one host
audit_host() {
  H="$1"
  echo ""
  echo "HOST: $H"
  echo "------------------------------------------------------------"

  # --- Version + server posture (two unauthenticated sources) ---
  # productInfo (Data API) and /fmws/serverinfo (the endpoint FileMaker Pro's
  # Hosts dialog uses). serverinfo often reports the version even when
  # productInfo withholds it, and exposes server security posture too.
  PCODE=$(code_get "https://$H/fmi/data/vLatest/productInfo")
  PINFO=$(curl -sk --max-time "$TIMEOUT" "https://$H/fmi/data/vLatest/productInfo" 2>/dev/null)
  VER=$(echo "$PINFO" | grep -oE '"version"[[:space:]]*:[[:space:]]*"[^"]+"' | head -1 \
        | sed -E 's/.*"version"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/')
  SIBODY=$(curl -sk --max-time "$TIMEOUT" "https://$H/fmws/serverinfo" 2>/dev/null)
  SIVER=$(echo "$SIBODY" | grep -oE '"ServerVersion"[[:space:]]*:[[:space:]]*"[^"]+"' | head -1 \
          | sed -E 's/.*"ServerVersion"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/' | awk '{print $1}')
  if [ -n "$VER" ]; then
    version_verdict "$VER" "Data API"
  elif [ -n "$SIVER" ]; then
    version_verdict "$SIVER" "fmws/serverinfo"
  elif fivexx "$PCODE"; then
    echo "  [INFO] Version    : WPE returned HTTP $PCODE (gateway/backend error); /fmws/serverinfo gave no version either"
  elif reachable "$PCODE"; then
    echo "  [INFO] Version    : productInfo responded (HTTP $PCODE) with no version and serverinfo gave none"
    echo "         -> verify patch level in the Admin Console"
  else
    echo "  [INFO] Version    : not readable (Data API off/blocked and /fmws/serverinfo gave none)"
  fi

  # --- /fmws/serverinfo: unauthenticated version + security posture ---
  # This endpoint answers without creds (FileMaker Pro needs it pre-login), so
  # its being open is normal; the posture flags it reveals are the findings.
  if echo "$SIBODY" | grep -qE '"result"[[:space:]]*:[[:space:]]*0'; then
    REQPW=$(echo "$SIBODY"  | grep -oE '"RequiresDBPasswords"[[:space:]]*:[[:space:]]*(true|false)'      | grep -oE '(true|false)' | head -1)
    DGAL=$(echo "$SIBODY"   | grep -oE '"DenyGuestAndAutoLogin"[[:space:]]*:[[:space:]]*"?(true|false)"?' | grep -oE '(true|false)' | head -1)
    UNENC=$(echo "$SIBODY"  | grep -oE '"AcceptUnencrypted"[[:space:]]*:[[:space:]]*(true|false)'        | grep -oE '(true|false)' | head -1)
    echo "  [INFO] ServerInfo : /fmws/serverinfo answers WITHOUT creds - exposes version & posture (normal for FMS)"
    if [ "$REQPW" = "false" ]; then
      echo "  [WARN] ServerInfo : RequiresDBPasswords=false - files may be hosted WITHOUT a password (unsecured files)"
      echo "             fix (on the server): fmsadmin set serverconfig securefilesonly=true"
    elif [ "$REQPW" = "true" ]; then
      echo "  [OK]   ServerInfo : RequiresDBPasswords=true - hosted files require a password"
    fi
    if [ "$DGAL" = "false" ]; then
      echo "  [WARN] ServerInfo : DenyGuestAndAutoLogin=false - guest/auto-login permitted (recommended: deny); each file still decides"
      echo "             fix (on the server): fmsadmin set serverprefs DenyGuestAndAutoLogin=true"
    elif [ "$DGAL" = "true" ]; then
      echo "  [OK]   ServerInfo : guest/auto-login denied server-wide (DenyGuestAndAutoLogin=true)"
    fi
    if [ "$UNENC" = "true" ]; then
      echo "  [INFO] ServerInfo : AcceptUnencrypted=true - server accepts unencrypted client connections (review if TLS is expected)"
    elif [ "$UNENC" = "false" ]; then
      echo "  [OK]   ServerInfo : AcceptUnencrypted=false - unencrypted client connections refused"
    fi
  elif [ -n "$SIBODY" ]; then
    echo "  [INFO] ServerInfo : /fmws/serverinfo responded but not the expected JSON"
  else
    echo "  [OK]   ServerInfo : /fmws/serverinfo not reachable"
  fi

  # --- Database inventory exposed over the Data API ---
  DBJSON=$(curl -sk --max-time "$TIMEOUT" "https://$H/fmi/data/vLatest/databases" 2>/dev/null)
  DBS=$(echo "$DBJSON" | grep -oE '"name"[[:space:]]*:[[:space:]]*"[^"]+"' \
        | sed -E 's/.*"name"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/')
  if [ -z "$DBS" ]; then
    echo "  [OK]   Data API   : no files exposed over REST (or Data API off)"
  else
    N=$(echo "$DBS" | grep -c .)
    echo "  [INFO] Data API   : $N file(s) exposed over REST:"
    OLDIFS="$IFS"; IFS='
'
    for DB in $DBS; do
      ENC=$(urlenc "$DB")
      # Guest test over Data API: anonymous session create (no credentials)
      SCODE=$(curl -sk -o "$TMP" -w '%{http_code}' --max-time "$TIMEOUT" \
              -X POST -H 'Content-Type: application/json' \
              "https://$H/fmi/data/vLatest/databases/$ENC/sessions" --data '{}' 2>/dev/null)
      if [ "$SCODE" = "200" ]; then
        GUEST_DAPI="GUEST ENABLED (anonymous REST login succeeded)"
        TOKEN=$(grep -oE '"token"[[:space:]]*:[[:space:]]*"[^"]+"' "$TMP" | head -1 \
                | sed -E 's/.*"([^"]+)".*/\1/')
        [ -n "$TOKEN" ] && curl -sk --max-time "$TIMEOUT" -X DELETE \
                "https://$H/fmi/data/vLatest/databases/$ENC/sessions/$TOKEN" >/dev/null 2>&1
      else
        GUEST_DAPI="guest off (HTTP $SCODE)"
      fi
      # Guest test over OData: anonymous read of the file's service document.
      # On a 200 (no creds) capture the exposed entity sets, then probe one
      # set for actual rows - one record only, field values never printed.
      OEXTRA=""
      OCODE=$(curl -sk -o "$TMP" -w '%{http_code}' --max-time "$TIMEOUT" \
              "https://$H/fmi/odata/v4/$ENC" 2>/dev/null)
      if [ "$OCODE" = "200" ]; then
        GUEST_ODATA="GUEST ENABLED (anonymous OData read)"
        SETS=$(grep -oE '"name"[[:space:]]*:[[:space:]]*"[^"]+"' "$TMP" \
               | sed -E 's/.*:[[:space:]]*"([^"]+)".*/\1/' | head -8 | paste -sd ',' -)
        [ -z "$SETS" ] && SETS="(none parsed)"
        FIRST=$(grep -oE '"name"[[:space:]]*:[[:space:]]*"[^"]+"' "$TMP" \
                | sed -E 's/.*:[[:space:]]*"([^"]+)".*/\1/' | head -1)
        REC="metadata only (no rows read)"
        if [ -n "$FIRST" ]; then
          RCODE=$(curl -sk -o "${TMP}.r" -w '%{http_code}' --max-time "$TIMEOUT" \
                  "https://$H/fmi/odata/v4/$ENC/$(urlenc "$FIRST")?\$top=1" 2>/dev/null)
          if [ "$RCODE" = "200" ] && grep -qE '"value"[[:space:]]*:[[:space:]]*\[[[:space:]]*\{' "${TMP}.r"; then
            REC="RECORDS READABLE WITHOUT CREDS"
          elif [ "$RCODE" != "200" ]; then
            REC="records not readable (HTTP $RCODE)"
          fi
          rm -f "${TMP}.r"
        fi
        OEXTRA="yes"
      else
        GUEST_ODATA="guest off (HTTP $OCODE)"
      fi
      # Flag the line if either path allowed anonymous access
      case "$GUEST_DAPI$GUEST_ODATA" in
        *GUEST\ ENABLED*) TAG="  [WARN]" ;;
        *)                TAG="  [OK]  " ;;
      esac
      echo "$TAG   - $DB"
      echo "             Data API guest: $GUEST_DAPI"
      echo "             OData guest   : $GUEST_ODATA"
      if [ "$OEXTRA" = "yes" ]; then
        echo "             OData exposes : $SETS"
        echo "             OData records : $REC"
      fi
    done
    IFS="$OLDIFS"
  fi

  # --- OData service root (server-level) ---
  # If the root ever returns 200 without creds it has handed back a catalog;
  # capture the names so the leak is shown, not just inferred.
  OROOT=$(curl -sk -o "$TMP" -w '%{http_code}' --max-time "$TIMEOUT" "https://$H/fmi/odata/v4" 2>/dev/null)
  if [ "$OROOT" = "200" ]; then
    CATS=$(grep -oE '"name"[[:space:]]*:[[:space:]]*"[^"]+"' "$TMP" \
           | sed -E 's/.*:[[:space:]]*"([^"]+)".*/\1/' | head -8 | paste -sd ',' -)
    echo "  [WARN] OData      : root returned a catalog WITHOUT creds (HTTP 200): ${CATS:-see body}"
  elif reachable "$OROOT"; then
    echo "  [INFO] OData      : service root reachable (HTTP $OROOT)"
  else
    echo "  [OK]   OData      : not reachable"
  fi

  # --- Other interfaces ---
  C_ADMIN443=$(code_get "https://$H/admin-console/")
  C_ADMIN16=$(code_get "https://$H:$ADMIN_PORT/admin-console/")

  # --- WebDirect: does an anonymous "Sign In as Guest" return the file list? ---
  # The guest button POSTs /fmi/webd?api=login_list; a result:"0" response
  # carries the home-page HTML enumerating the hosted WebDirect files. The
  # names appear in the thumbnail URLs as /docws/<Name>?fms-command=getthumb.
  WCODE=$(code_get "https://$H/fmi/webd/")
  WBODY=$(curl -sk --max-time "$TIMEOUT" -X POST "https://$H/fmi/webd?api=login_list" 2>/dev/null)
  if echo "$WBODY" | grep -q '"result"[[:space:]]*:[[:space:]]*"0"'; then
    WDBS=$(echo "$WBODY" | grep -oE '/docws/[^?"]+\?fms-command=getthumb' \
           | sed -E 's#/docws/([^?]+)\?.*#\1#' | sort -u | paste -sd ',' -)
    [ -z "$WDBS" ] && WDBS="(result:0 but no names parsed)"
    echo "  [WARN] WebDirect  : guest sign-in returns the file list WITHOUT creds: $WDBS"
  elif reachable "$WCODE"; then
    echo "  [OK]   WebDirect  : reachable (HTTP $WCODE) - guest list not returned"
  else
    echo "  [OK]   WebDirect  : not reachable"
  fi

  # --- XML CWP + active CVE-2026-86934 auth-bypass probe ---
  # Baseline: GET -dbnames with no header. Then the same request with the
  # forged header X-FMI-PE-ExtendedPrivilege: 1. If the header turns a blocked
  # response (error 959 TechnologyDisabled) into a successful listing, the
  # server is vulnerable to CVE-2026-86934. Read-only: -dbnames only, never a
  # -new/-edit/-delete grammar. After a WAF/proxy rule strips the header, this
  # same check confirms the mitigation (bypass goes back to blocked).
  XURL="https://$H/fmi/xml/fmresultset.xml?-dbnames"
  XBASE_CODE=$(curl -sk -o "$TMP" -w '%{http_code}' --max-time "$TIMEOUT" "$XURL" 2>/dev/null)
  XBASE_ERR=$(grep -oE 'error code="[0-9]+"' "$TMP" | head -1 | grep -oE '[0-9]+')
  XBYP_CODE=$(curl -sk -o "$TMP" -w '%{http_code}' --max-time "$TIMEOUT" \
              -H 'X-FMI-PE-ExtendedPrivilege: 1' "$XURL" 2>/dev/null)
  XBYP_ERR=$(grep -oE 'error code="[0-9]+"' "$TMP" | head -1 | grep -oE '[0-9]+')
  XBYP_DBS=$(grep -oE '<data>[^<]+</data>' "$TMP" | sed -E 's#</?data>##g' | sort -u | paste -sd ',' -)
  if fivexx "$XBASE_CODE" || fivexx "$XBYP_CODE"; then
    echo "  [INFO] XML CWP    : INCONCLUSIVE - WPE returned HTTP $XBASE_CODE/$XBYP_CODE (backend down); re-run when the WPE is healthy"
  elif ! reachable "$XBASE_CODE" && ! reachable "$XBYP_CODE"; then
    echo "  [OK]   XML CWP    : not reachable"
  elif [ "$XBYP_ERR" = "0" ] && [ "$XBASE_ERR" != "0" ]; then
    echo "  [WARN] XML CWP    : VULNERABLE to CVE-2026-86934 - bypass header returned data while the plain request was blocked (err ${XBASE_ERR:-?}). PATCH to 26.0.3 now."
    [ -n "$XBYP_DBS" ] && echo "             leaked db names: $XBYP_DBS"
  elif [ "$XBYP_ERR" = "0" ] || [ "$XBASE_ERR" = "0" ]; then
    echo "  [WARN] XML CWP    : enabled, returns db names WITHOUT creds (err 0) - disable XML publishing and confirm patch (CVE-2026-86934)"
    [ -n "$XBYP_DBS" ] && echo "             db names: $XBYP_DBS"
  elif [ "$XBASE_ERR" = "959" ] && [ -z "$XBYP_ERR" ]; then
    echo "  [INFO] XML CWP    : INCONCLUSIVE - XML disabled (err 959) but bypass gave no clean FileMaker error (HTTP $XBYP_CODE); re-run when the WPE is healthy to confirm the bypass is blocked"
  elif [ -n "$XBASE_ERR" ] || [ -n "$XBYP_ERR" ]; then
    echo "  [OK]   XML CWP    : blocked (plain err ${XBASE_ERR:-none}, bypass err ${XBYP_ERR:-none}) - header bypass rejected, not vulnerable"
  elif [ "$XBASE_CODE" = "403" ] || [ "$XBYP_CODE" = "403" ]; then
    echo "  [OK]   XML CWP    : blocked at the edge (HTTP 403 on /fmi/xml/) - path forbidden by a proxy/WAF, not vulnerable"
  else
    echo "  [INFO] XML CWP    : responded (HTTP $XBASE_CODE/$XBYP_CODE) but no CWP error code - likely not FMS CWP here"
  fi

  # Admin Console runs on 443 at /admin-console/ AND (historically) on :16000.
  # Blocking the port does NOT block the 443 path - check both. A 404 means
  # the path isn't present; 000 means no response.
  if admin_hit "$C_ADMIN443"; then
    echo "  [WARN] Admin Con. : reachable from HERE on 443 at /admin-console/ (HTTP $C_ADMIN443) - expected if your IP is allow-listed; else restrict to trusted IPs/VPN"
  else
    echo "  [OK]   Admin Con. : /admin-console/ on 443 not reachable from here"
  fi
  if admin_hit "$C_ADMIN16"; then
    echo "  [WARN] Admin Con. : port $ADMIN_PORT reachable from HERE (HTTP $C_ADMIN16) - expected if your IP is allow-listed; else restrict to trusted IPs/VPN"
  else
    echo "  [OK]   Admin Con. : port $ADMIN_PORT not reachable from here"
  fi

  # --- OttoFMS admin/API reachability ---
  # OttoFMS manages the whole server; its console/API should never face the
  # public internet. Check the 443 /otto/ path and the default :3030 console.
  O_OTTO443=$(code_get "https://$H/otto/")
  O_OTTO3030=$(code_get "https://$H:3030/")
  if admin_hit "$O_OTTO443"; then
    echo "  [WARN] OttoFMS    : /otto/ reachable from HERE on 443 (HTTP $O_OTTO443) - expected if your IP is allow-listed; else restrict to trusted IPs/VPN"
  else
    echo "  [OK]   OttoFMS    : /otto/ on 443 not reachable from here"
  fi
  if admin_hit "$O_OTTO3030"; then
    echo "  [WARN] OttoFMS    : console port 3030 reachable from HERE (HTTP $O_OTTO3030) - expected if your IP is allow-listed; else restrict to trusted IPs/VPN"
  else
    echo "  [OK]   OttoFMS    : console port 3030 not reachable from here"
  fi

  # --- FileMaker Server Admin API ---
  # Auth-gated, but should not face the public internet; treat like the console.
  C_ADMINAPI=$(code_get "https://$H/fmi/admin/api/v2/")
  if admin_hit "$C_ADMINAPI"; then
    echo "  [WARN] Admin API  : /fmi/admin/api/v2/ reachable from HERE (HTTP $C_ADMINAPI) - expected if your IP is allow-listed; else restrict to trusted IPs/VPN"
  else
    echo "  [OK]   Admin API  : /fmi/admin/api/v2/ not reachable from here"
  fi

  # --- Plain HTTP (:80): is it open, and does it redirect to HTTPS? ---
  # curl fills %{redirect_url} with the Location header even without -L.
  H80=$(curl -s -o /dev/null -w '%{http_code}|%{redirect_url}' --max-time "$TIMEOUT" "http://$H/" 2>/dev/null)
  H80CODE=${H80%%|*}; H80LOC=${H80#*|}
  if ! reachable "$H80CODE"; then
    echo "  [OK]   HTTP :80   : not reachable"
  elif echo "$H80CODE" | grep -qE '^3'; then
    case "$H80LOC" in
      https://*) echo "  [OK]   HTTP :80   : redirects to HTTPS ($H80CODE)" ;;
      *)         echo "  [WARN] HTTP :80   : redirects off-TLS to ${H80LOC:-unknown} ($H80CODE) - review" ;;
    esac
  else
    echo "  [WARN] HTTP :80   : serves content on plain HTTP (HTTP $H80CODE) - should redirect to 443"
  fi

  # --- TLS certificate expiry ---
  ENDDATE=$(echo | openssl s_client -connect "$H:443" -servername "$H" 2>/dev/null \
            | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2)
  if [ -z "$ENDDATE" ]; then
    echo "  [INFO] TLS cert   : could not read"
  elif echo | openssl s_client -connect "$H:443" -servername "$H" 2>/dev/null \
       | openssl x509 -noout -checkend 2592000 >/dev/null 2>&1; then
    echo "  [OK]   TLS cert   : valid, expires $ENDDATE"
  else
    echo "  [WARN] TLS cert   : expires within 30 days ($ENDDATE)"
  fi
}

footer() {
  echo ""
  echo "============================================================"
  echo "Done. [WARN] = review; [INFO] = reachable, confirm it's intended."
  echo "Admin-only items (admin password strength, account/privilege review)"
  echo "are not visible here - see the checklist."
}

echo "FileMaker host audit  v$VERSION  -  $(date '+%Y-%m-%d %H:%M:%S')"
echo "============================================================"
echo "Note: 'reachable' means reachable from THIS machine's network. On a"
echo "server that allow-lists your IP, a reachable admin/Otto/API endpoint is"
echo "expected - confirm true public exposure from an outside network."

# --- Mode selection ---
if [ $# -eq 0 ]; then
  # Interactive: prompt for one host at a time; blank line to quit.
  echo "Interactive mode. Enter a hostname to audit, or press Enter to quit."
  while true; do
    printf 'Hostname> '
    read -r H || break
    [ -z "$H" ] && break
    audit_host "$H"
  done
  footer
  exit 0
fi

if [ $# -eq 1 ] && [ -f "$1" ]; then
  # File of hosts
  HOSTS=$(grep -v '^[[:space:]]*#' "$1" | grep -v '^[[:space:]]*$' | awk '{print $1}')
else
  HOSTS="$*"
fi

for H in $HOSTS; do
  audit_host "$H"
done
footer
