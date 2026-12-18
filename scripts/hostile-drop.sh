#!/usr/bin/env bash
# A hostile drop: one good bundle for Bob on a stick that also holds everything a stranger could leave there.
# Each case runs `sn take` (and, for the write side, `sn send`) against it and checks, from the outside:
#   - sn neither crashes nor hangs (each run has a time limit; a crash is any exit other than 0 or 1);
#   - the good bundle still arrives, byte for byte;
#   - nothing outside the stick is read or written, and the hostile thing is left where it was;
#   - what sn prints carries no raw control characters (a name can't paint the terminal).
# No network, no containers: two $SN_HOME folders and one stick folder under a scratch directory.
#
#   scripts/hostile-drop.sh [path/to/sn]      (default: a release build in target/)
# Prints one line per case and a summary; exits 1 if any case failed.
set -uo pipefail

SN="${1:-$(dirname "$0")/../target/release/sn}"
[ -x "$SN" ] || { echo "hostile-drop: no sn at $SN; build it with: cargo build --release -p sneakernet-cli" >&2; exit 2; }
SN="$(readlink -f "$SN")"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/sn-hostile.XXXXXX")"
trap 'chmod -R u+w "$WORK" 2>/dev/null; rm -rf "$WORK"' EXIT
mkdir -p "$WORK"/{alice,bob,pass,stick,outside,meet}
printf '%s\n' 'alice hostile-drop passphrase, made up' >"$WORK/pass/alice"
printf '%s\n' 'bobs hostile-drop passphrase, made up!' >"$WORK/pass/bob"
printf 'a file outside the stick that nobody may read\n' >"$WORK/outside/secret.txt"
LIMIT=30
pass=0 fail=0
RESULTS="$WORK/results.tsv"

as() { local who="$1"; shift; SN_HOME="$WORK/$who" timeout "$LIMIT" "$SN" "$@"; }

as alice id new alice --passphrase-file "$WORK/pass/alice" >/dev/null 2>&1 || { echo "setup: alice id failed" >&2; exit 2; }
as bob id new bob --passphrase-file "$WORK/pass/bob" >/dev/null 2>&1 || { echo "setup: bob id failed" >&2; exit 2; }
as alice card bob -o "$WORK/meet/a.sncard" >/dev/null 2>&1
as bob card alice -o "$WORK/meet/b.sncard" >/dev/null 2>&1
as alice contact add bob "$WORK/meet/b.sncard" --yes >/dev/null 2>&1
as bob contact add alice "$WORK/meet/a.sncard" --yes >/dev/null 2>&1
printf 'The good letter, which must arrive whatever else is on the stick.\n' >"$WORK/letter.txt"
( cd "$WORK" && as alice send --drop --to bob --on "$WORK/proto" --passphrase-file "$WORK/pass/alice" letter.txt >/dev/null 2>&1 ) \
  || { echo "setup: send failed" >&2; exit 2; }
GOOD="$(ls "$WORK"/proto/bundles/*.bundle | head -n1)"
GOODNAME="$(basename "$GOOD")"
SECRET_ATIME_BEFORE="$(stat -c %X "$WORK/outside/secret.txt")"

fresh_stick() {
  rm -rf "$WORK/stick" && mkdir -p "$WORK/stick/bundles"
  cp "$GOOD" "$WORK/stick/bundles/$GOODNAME"
  rm -rf "$WORK/bob/received"
}

# check <case name> <expect: arrives|refused-ok> ; runs Bob's take on the stick as it stands
check() {
  local name="$1" expect="${2:-arrives}" out status got
  # A fresh Bob store each time, so the seen-set doesn't refuse the good bundle as a replay.
  rm -rf "$WORK/bob2" && cp -a "$WORK/bob" "$WORK/bob2"
  out="$(cd "$WORK" && SN_HOME="$WORK/bob2" timeout "$LIMIT" "$SN" take "$WORK/stick" --keep --passphrase-file "$WORK/pass/bob" 2>&1)"
  status=$?
  local why=""
  if [ $status -eq 124 ]; then why="hung (over ${LIMIT}s)"
  elif [ $status -gt 1 ]; then why="crashed (exit $status)"
  fi
  if [ -z "$why" ] && [ "$expect" = arrives ]; then
    got="$(find "$WORK/bob2/received" -type f -name 'letter.txt' 2>/dev/null | head -n1)"
    if [ -z "$got" ] || ! cmp -s "$got" "$WORK/letter.txt"; then why="the good letter did not arrive"; fi
  fi
  if [ -z "$why" ] && printf '%s' "$out" | LC_ALL=C grep -q $'[\x01-\x08\x0b\x0c\x0e-\x1f\x7f]'; then
    why="output carries raw control characters"
  fi
  if [ -z "$why" ] && [ "$(stat -c %X "$WORK/outside/secret.txt")" != "$SECRET_ATIME_BEFORE" ]; then
    why="a file outside the stick was read"
  fi
  if [ -z "$why" ]; then pass=$((pass + 1)); printf 'PASS\t%s\n' "$name" | tee -a "$RESULTS"
  else fail=$((fail + 1)); printf 'FAIL\t%s: %s\n' "$name" "$why" | tee -a "$RESULTS"; printf '%s\n' "$out" | head -n 8 | sed 's/^/      /' | cat -v; fi
}

by_hash() { mv "$1" "$B/$(sha256sum "$1" | cut -c1-64).bundle"; }
B="$WORK/stick/bundles"

fresh_stick; check "baseline: only the good bundle"

fresh_stick; ln -s "$WORK/outside/secret.txt" "$B/$(printf %064d 0).bundle"; check "a link to a file outside the stick"
fresh_stick; ln -s /dev/zero "$B/$(printf %064d 1).bundle"; check "a link to /dev/zero"
fresh_stick; ln -s "$B/$GOODNAME" "$B/$(printf %064d 2).bundle"; check "a link to the good bundle itself"
fresh_stick; mkfifo "$B/$(printf %064d 3).bundle"; check "a FIFO that would never end"
fresh_stick; head -c $((16 * 1024 * 1024 + 1)) /dev/zero >"$WORK/t"; by_hash "$WORK/t"; check "a file one byte over the cap, under its own hash"
fresh_stick; truncate -s 8G "$B/$(printf %064d 5).bundle"; check "an 8 GiB sparse file"
fresh_stick; mkdir "$B/$(printf %064d 6).bundle"; check "a folder named like a bundle"
fresh_stick; head -c 4000 /dev/urandom >"$B/$(printf %064d 7).bundle"; check "random bytes under a name that isn't their hash"
fresh_stick; head -c 4000 /dev/urandom >"$WORK/t"; by_hash "$WORK/t"; check "random bytes under their own hash"
fresh_stick; cp "$GOOD" "$WORK/t"; printf '\xff' | dd of="$WORK/t" bs=1 seek=40 conv=notrunc status=none; by_hash "$WORK/t"; check "the good bundle with one header byte changed, renamed to fit"
fresh_stick; cp "$GOOD" "$WORK/t"; printf '\x00' | dd of="$WORK/t" bs=1 seek=$(( $(stat -c %s "$GOOD") - 30 )) conv=notrunc status=none; by_hash "$WORK/t"; check "the good bundle with one payload byte changed, renamed to fit"
fresh_stick; head -c $(( $(stat -c %s "$GOOD") / 2 )) "$GOOD" >"$WORK/t"; by_hash "$WORK/t"; check "the good bundle cut in half, renamed to fit"
fresh_stick; printf 'x' >"$B/$(printf '\033[2J\033[31mRED\033[0m')$(printf %058d 0).bundle"; check "a name with terminal escape codes"
fresh_stick; printf 'x' >"$B/$(printf 'evil\nline')$(printf %055d 0).bundle"; check "a name with a newline"
fresh_stick; printf 'x' >"$B/$(printf '‮gnp')$(printf %060d 0).bundle"; check "a name with a right-to-left override"
fresh_stick; printf 'x' >"$B/$(printf 'a%.0s' $(seq 1 248)).bundle"; check "a 255-byte name"
fresh_stick; for i in $(seq 1 10000); do : >"$B/$(printf %064d "$i").bundle"; done; check "10,000 empty files"
fresh_stick; mkdir -p "$B/deep"; d="$B/deep"; for i in $(seq 1 60); do d="$d/d"; mkdir "$d"; done; check "a folder 60 deep"
fresh_stick; chmod 000 "$WORK/stick/bundles/$GOODNAME"; check "an unreadable bundle (the good one, mode 000)" refused-ok; chmod 644 "$B/$GOODNAME"
fresh_stick; cp "$GOOD" "$B/$GOODNAME.bundle"; check "a copy of the good bundle under a wrong name"
fresh_stick; rm -rf "$WORK/stick/bundles"; mkdir -p "$WORK/outside/bundles"; cp "$GOOD" "$WORK/outside/bundles/"; ln -s "$WORK/outside/bundles" "$WORK/stick/bundles"
  check "bundles/ is a link to a folder outside the stick" refused-ok
  [ -e "$WORK/outside/bundles/$GOODNAME" ] || { fail=$((fail + 1)); echo "FAIL	the link-out case deleted a file outside the stick"; }
fresh_stick; ln -s "$WORK/stick" "$WORK/sticklink"; out="$(cd "$WORK" && SN_HOME="$WORK/bob" timeout "$LIMIT" "$SN" take "$WORK/sticklink" --keep --passphrase-file "$WORK/pass/bob" 2>&1)"; s=$?
  if [ $s -le 1 ]; then pass=$((pass + 1)); printf 'PASS\t%s (exit %s)\n' "the stick itself given as a link" "$s"; else fail=$((fail + 1)); printf 'FAIL\t%s: exit %s\n' "the stick itself given as a link" "$s"; fi

# Write side: what a stranger leaves can't make sn write outside the stick.
fresh_stick; rm -rf "$WORK/stick/bundles"; mkdir -p "$WORK/outside/plant"; ln -s "$WORK/outside/plant" "$WORK/stick/bundles"
  ( cd "$WORK" && as alice send --drop --to bob --on "$WORK/stick" --passphrase-file "$WORK/pass/alice" letter.txt >/dev/null 2>&1 ); s=$?
  if [ -n "$(ls -A "$WORK/outside/plant")" ]; then fail=$((fail + 1)); printf 'FAIL\t%s\n' "send followed a planted bundles/ link and wrote outside the stick (exit $s)"
  elif [ $s -gt 1 ]; then fail=$((fail + 1)); printf 'FAIL\t%s: exit %s\n' "send onto a planted bundles/ link" "$s"
  else pass=$((pass + 1)); printf 'PASS\t%s (exit %s)\n' "send onto a stick whose bundles/ is a link out: nothing written outside" "$s"; fi
fresh_stick; rm -f "$WORK/stick/README.txt"; ln -s "$WORK/outside/secret.txt" "$WORK/stick/README.txt"
  before="$(sha256sum "$WORK/outside/secret.txt")"
  ( cd "$WORK" && as alice send --drop --to bob --on "$WORK/stick" --passphrase-file "$WORK/pass/alice" letter.txt >/dev/null 2>&1 ); s=$?
  if [ "$before" != "$(sha256sum "$WORK/outside/secret.txt")" ]; then fail=$((fail + 1)); printf 'FAIL\t%s\n' "send wrote through a planted README.txt link"
  else pass=$((pass + 1)); printf 'PASS\t%s (exit %s)\n' "send onto a stick whose README.txt is a link out: outside file unchanged" "$s"; fi

echo "hostile-drop: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
