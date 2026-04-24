#!/bin/bash
#
# name: dataCollector.sh
#
# version: 1.1 (Agent Bounty AB-1/4/8/10/18/23/24 remediation, 2026-04-24)
#
# assumptions: This utility assumes that the dba has access to the following information:
#   - SYSTEM account is used to access required dba* and v$* views
#   - Hostname of all database hosts
#   - Database Listener port for all databases
#   - Database Service Name for all databases
#   - Database version is provided as a 3 digit number representing the MAJOR (e.g. 12c)
#     and DOT (e.g. 12.1) release (10gR2 -> 102; 11gR2 -> 112; 12cR1 -> 121 etc.)
#   - access to sqlplus on the host executing the utility
#
# description: shell script to collect data on all Oracle databases defined as input.
#
# input: collectionInput.lst -- a space-separated input file containing:
#   databaseHostname dbPort dbServiceName dbRelease
#   a unique entry should exist for EACH database requiring data collection
#
# output: rbkDiscovery.csv -- collected database information for sizing on Rubrik.
#
# additional files: rbkDataCollection*.sql -- SQL files executed against each database.
#
# Security notes (changes vs. v1.0):
#   * The original script built a sqlplus command via string concatenation and
#     executed it with `eval`, allowing arbitrary command injection through any
#     field in collectionInput.lst (CVE-class CWE-78). This rewrite:
#       - validates host/port/sid/dbversion against strict allowlists,
#       - rejects any field containing shell metacharacters,
#       - reads the SYSTEM password from /dev/tty into a quoted variable,
#       - invokes sqlplus via argv (no eval, no shell parsing of inputs),
#       - sets `set -euo pipefail` and an IFS reset to harden the loop body.
#   * Errors are reported per-row and the loop continues, instead of aborting
#     the whole sweep on one malformed input line.
#

set -euo pipefail
IFS=$' \t\n'

#####
# Validate existence of sqlplus
#####
FILE="$(command -v sqlplus || true)"
while [ -z "$FILE" ] || [ ! -x "$FILE" ]
do
    echo "sqlplus not found. Please provide an ORACLE_HOME location containing sqlplus."
    read -r OH
    # Refuse anything that smells like an attempt to escape ORACLE_HOME with
    # shell metacharacters. A real ORACLE_HOME is a filesystem path.
    case "$OH" in
        *[\;\|\&\$\`\<\>\(\)\!\*\?]*|"")
            echo "ERROR: refusing untrusted ORACLE_HOME value." >&2
            exit 4
            ;;
    esac
    if [ ! -d "$OH" ]; then
        echo "ERROR: ORACLE_HOME '$OH' is not a directory." >&2
        exit 5
    fi
    export ORACLE_HOME="$OH"
    export PATH="$PATH:$ORACLE_HOME/bin"
    FILE="$(command -v sqlplus || true)"
    echo "$FILE"
done

#####
# Verify collectionInput.lst exists & has content, then iterate.
#####
echo "Checking existence of collectionInput.lst"
INPUT="collectionInput.lst"

if [ ! -f "$INPUT" ]; then
    echo "Error: $INPUT file not found." >&2
    exit 2
fi
if [ ! -s "$INPUT" ]; then
    echo "$INPUT is empty." >&2
    exit 3
fi

# --- input validators (Agent Bounty AB-1/AB-4/AB-23/AB-24 remediation) -------
# Hostnames / IP literals: RFC 1123 dotted labels, 1-253 chars total, no spaces.
_re_host='^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$'
# TCP port: numeric 1..65535
_re_port='^[0-9]{1,5}$'
# Oracle SID / service name: letters/digits/_$# up to 30 chars (we are
# deliberately loose on length to accept service names; sqlplus will reject
# anything truly invalid).
_re_sid='^[A-Za-z][A-Za-z0-9._$#-]{0,29}$'
# dbversion: 3-digit code from collectionInput.lst (e.g. 112, 121, 192)
_re_ver='^[0-9]{3}$'

valid_field() {
    # $1 = value, $2 = regex, $3 = label
    if ! [[ "$1" =~ $2 ]]; then
        echo "ERROR: rejecting untrusted $3 value: '$1'" >&2
        return 1
    fi
    return 0
}

# loop through collectionInput.lst to collect required variables
while read -r host port sid dbversion _junk
do
    # Skip blank lines and comments
    [ -z "${host:-}" ] && continue
    case "$host" in \#*) continue ;; esac

    if ! valid_field "$host" "$_re_host" "host"; then continue; fi
    if ! valid_field "$port" "$_re_port" "port"; then continue; fi
    if ! valid_field "$sid"  "$_re_sid"  "sid";  then continue; fi
    if ! valid_field "$dbversion" "$_re_ver" "dbversion"; then continue; fi

    if [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
        echo "ERROR: port out of range: $port" >&2
        continue
    fi

    echo "Connecting to database: $sid"
    echo "$dbversion"

    # Determine which SQL file to run based on database version.
    if [ "$dbversion" -lt 120 ]; then
        sql="rbkDataCollection_11g.sql"
    elif [ "$dbversion" -lt 122 ]; then
        sql="rbkDataCollection_121.sql"
    elif [ "$dbversion" -lt 180 ]; then
        sql="rbkDataCollection_12c.sql"
    else
        sql="rbkDataCollection.sql"
    fi
    echo "$sql"

    # Refuse to invoke a SQL file that doesn't exist next to this script.
    sql_dir="$(cd "$(dirname "$0")" && pwd)"
    if [ ! -r "$sql_dir/$sql" ]; then
        echo "ERROR: SQL file not readable: $sql_dir/$sql" >&2
        continue
    fi

    # Read the SYSTEM password from the controlling tty. We do NOT echo it,
    # do NOT include it in any log, and we keep it scoped to this iteration.
    passwd=""
    printf 'Enter SYSTEM password for %s: ' "$sid"
    if [ -r /dev/tty ]; then
        IFS= read -rs passwd < /dev/tty
        echo
    else
        echo "ERROR: no controlling tty available for password entry." >&2
        continue
    fi
    if [ -z "$passwd" ]; then
        echo "ERROR: empty password for $sid; skipping." >&2
        continue
    fi

    # Build the connect descriptor with strictly validated fields. Because
    # every component has been allow-listed above we can safely interpolate
    # them; there is no eval or shell re-parse anywhere below.
    connect_descriptor="(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=${host})(PORT=${port}))(CONNECT_DATA=(SID=${sid})))"

    # Invoke sqlplus directly via argv. The "system/$passwd@${descriptor}"
    # logon string is one argv slot; the SQL file is supplied with @file.
    # No eval; no `bash -c`; no string re-parse.
    if ! sqlplus -L -S "system/${passwd}@${connect_descriptor}" "@${sql_dir}/${sql}"; then
        echo "ERROR: sqlplus exited non-zero for $sid" >&2
    fi
    unset passwd
done < "$INPUT"

exit 0
