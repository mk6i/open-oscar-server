#!/bin/bash
# Re-encodes ICQ profile text stored in a legacy code page as UTF-8.
#
# Before the server converted profile text at the protocol boundary, it stored
# whatever bytes a client sent. Vintage clients write their ANSI code page, so
# the users table holds a mix of UTF-8 and code-page text. This rewrites every
# profile value that is not valid UTF-8, and leaves the rest alone.
#
# Usage: ./scripts/recode_icq_profiles.sh [--charset NAME] [--apply] DATABASE
#   --charset NAME  charset of the stored text, same as the server's
#                   ICBM_LEGACY_CHARSET (default: Windows1251)
#   --apply         write the changes; without it only a report is printed
#
# Back up the database before using --apply. Requires sqlite3 and iconv.

set -euo pipefail

usage() {
    echo "Usage: $0 [--charset NAME] [--apply] DATABASE" >&2
    exit 1
}

charset="Windows1251"
apply=false
db=""
while [ $# -gt 0 ]; do
    case "$1" in
        --charset) [ $# -ge 2 ] || usage; charset="$2"; shift ;;
        --apply) apply=true ;;
        -*) usage ;;
        *) [ -z "$db" ] || usage; db="$1" ;;
    esac
    shift
done
[ -n "$db" ] || usage

# sqlite3 would create a missing database
[ -f "$db" ] || { echo "Error: no such file: $db" >&2; exit 1; }
for tool in sqlite3 iconv; do
    command -v "$tool" >/dev/null || { echo "Error: $tool is not installed" >&2; exit 1; }
done

# ICBM_LEGACY_CHARSET names to iconv names
case "$(echo "$charset" | tr '[:upper:]' '[:lower:]')" in
    windows125[0-8]) iconv_charset="CP${charset:7}" ;;
    koi8r) iconv_charset="KOI8-R" ;;
    koi8u) iconv_charset="KOI8-U" ;;
    *) echo "Error: unsupported charset: $charset" >&2; exit 1 ;;
esac

query() {
    sqlite3 -batch -bail -noheader -list -separator '|' "$db" "$1"
}

# Text travels as hex, so no byte in it can break the output or the SQL.
unhex() {
    printf '%b' "$(printf '%s' "$1" | sed 's/../\\x&/g')"
}

tohex() {
    od -An -v -tx1 | tr -d ' \n' | tr 'a-f' 'A-F'
}

# One SELECT per profile column, returning the values that are not pure ASCII.
select=$(query "
    SELECT group_concat(
        'SELECT ''' || name || ''', hex(' || name || '), hex(identScreenName), identScreenName' ||
        ' FROM users WHERE ' || name || ' GLOB ''*[^'' || char(1) || ''-'' || char(127) || '']*''',
        ' UNION ALL ')
    FROM pragma_table_info('users')
    WHERE upper(type) = 'TEXT' AND (name GLOB 'icq_*' OR name GLOB 'aim_*')")
[ -n "$select" ] || { echo "Error: $db has no ICQ profile columns" >&2; exit 1; }
rows=$(query "$select")

updates=""
changed=0
skipped=0
while IFS='|' read -r column old user_hex user; do
    [ -n "$column" ] || continue
    if unhex "$old" | iconv -f UTF-8 -t UTF-8 >/dev/null 2>&1; then
        continue
    fi
    if ! new=$(unhex "$old" | iconv -f "$iconv_charset" -t UTF-8 2>/dev/null | tohex); then
        echo "skip $user $column: not valid $charset either"
        skipped=$((skipped + 1))
        continue
    fi
    echo "$user $column: $(unhex "$new" | LC_ALL=C tr '\000-\037\177' ' ')"
    changed=$((changed + 1))
    # the old value is checked again in case the user changed it meanwhile
    updates+="UPDATE users SET $column = CAST(x'$new' AS TEXT)
        WHERE identScreenName = CAST(x'$user_hex' AS TEXT) AND hex($column) = '$old';"$'\n'
done <<< "$rows"

if [ "$apply" = true ] && [ "$changed" -gt 0 ]; then
    printf '.timeout 10000\nBEGIN IMMEDIATE;\n%sCOMMIT;\n' "$updates" | sqlite3 -batch -bail "$db"
    echo "$changed values recoded, $skipped skipped"
else
    echo "$changed values to recode, $skipped skipped"
fi
