#!/usr/bin/env bash
# Rehearses replacing a running node's program by a newer one and going back, on copies: the
# database it is given is only read. Fails at the first thing that isn't as it was.
#
#   scripts/rehearse-move.sh <node.db or .sql dump> <old aza-node> <new aza-node> [<node's URL>]
#
# Needs sqlite3 and curl.
set -euo pipefail
[ $# -ge 3 ] || { sed -n '2,8p' "$0" >&2; exit 64; }
from=$1 old=$2 new=$3 url=${4:-https://node.aza.network}
dir=$(mktemp -d); db=$dir/node.db; pid=
trap '[ -z "$pid" ] || kill "$pid" 2>/dev/null; rm -rf "$dir"' EXIT
port=${PORT:-28341}

case $from in
  *.sql) sqlite3 -bail "$db" < "$from" ;;
  *) sqlite3 -readonly "$from" ".backup '$db'" ;;
esac
[ "$(sqlite3 "$db" 'PRAGMA integrity_check')" = ok ] || { echo "the database is damaged" >&2; exit 1; }
tables=$(sqlite3 "$db" "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT IN ('nonces', 'pairing') ORDER BY name")
sqlite3 "$db" "SELECT hex(identity) FROM changes GROUP BY identity" | tr A-F a-f > "$dir/accounts"

# Every row of the tables the old node has, whatever else there is by now.
rows() {
  for t in $tables; do
    local columns
    columns=$(sqlite3 "$db" "SELECT group_concat('quote(\"' || name || '\")', '||'',''||') FROM pragma_table_info('$t')")
    echo "$t $(sqlite3 "$db" "SELECT $columns FROM \"$t\"" | LC_ALL=C sort | cksum)"
  done
}

start() {
  "$1" --url "$url" --listen "127.0.0.1:$port" --db "$db" 2>> "$dir/log" & pid=$!
  for _ in $(seq 512); do
    curl -sf "http://127.0.0.1:$port/healthz" > /dev/null && return
    kill -0 $pid 2>/dev/null || break
    sleep 0.125
  done
  echo "$1 didn't start:" >&2; tail -5 "$dir/log" >&2; exit 1
}

stop() { kill $pid; wait $pid 2>/dev/null || true; pid=; }

# What anyone may ask about each account.
answers() {
  while read -r id; do
    for what in log profile; do
      echo "$id $what $(curl -s -w '%{http_code}' "http://127.0.0.1:$port/aza/v1/$what/$id" | cksum)"
    done
  done < "$dir/accounts"
}

same() { cmp -s "$dir/$1" "$dir/$2" || { echo "$3:" >&2; diff "$dir/$1" "$dir/$2" | head -8 >&2; exit 1; }; echo "ok: $4"; }

start "$old"; answers > "$dir/answers.old"; stop; rows > "$dir/rows.old"
begun=$(date +%s); start "$new"; took=$(($(date +%s) - begun))
answers > "$dir/answers.new"; stop; rows > "$dir/rows.new"
same answers.old answers.new "answers changed" "$(wc -l < "$dir/accounts" | tr -d ' ') accounts answer as before (the new node was up after ${took} s)"
same rows.old rows.new "the new node changed rows" "every row is as it was"
start "$old"; answers > "$dir/answers.back"; stop; rows > "$dir/rows.back"
same answers.old answers.back "going back changed answers" "the old node runs on it again and answers as before"
same rows.old rows.back "going back changed rows" "and every row is as it was"
start "$new"; answers > "$dir/answers.again"; stop
same answers.old answers.again "going forward again changed answers" "forward again"
"$new" --check "$db" || { [ -z "$(sqlite3 "$db" "SELECT 1 FROM chunks LIMIT 1")" ] && exit 1; echo "(the chunks are backed up apart)"; }
