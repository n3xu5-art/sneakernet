#!/usr/bin/env bash
# The trial of `sn` (SN-1c): two people who have never shared anything but a stick, each in a rootless Podman container with no network.
#
# Alice, Bob and Carol each get a container of debian:stable-slim run with `--network none`, their own folder for $SN_HOME, and the same
# folder from the host mounted as the stick. The `sn` built on the host (release) is mounted read-only. Cards cross by the shared folder,
# which stands in for meeting. The script says each step in a sentence and exits non-zero at the first thing that is not as it should be.
# The image is pulled first (with the network, if it isn't here); everything after that runs without one.
set -euo pipefail
cd "$(dirname "$0")/.."

IMAGE="docker.io/library/debian:stable-slim"

say() { printf '%s\n' "$*"; }
die() { printf 'TRIAL FAILED: %s\n' "$*" >&2; exit 1; }

if ! command -v podman >/dev/null 2>&1; then
    say "The trial needs Podman, and it isn't installed here, so it was not run. Install it (on Debian: sudo apt install podman) and run it again."
    exit 1
fi

say "Building sn for release on this machine."
cargo build --release --locked -p sneakernet-cli
SN="$PWD/target/release/sn"
[ -x "$SN" ] || die "the release build of sn isn't at $SN."

if ! podman image exists "$IMAGE"; then
    say "Pulling $IMAGE once, with the network. The containers themselves run without one."
    podman pull --quiet "$IMAGE" >/dev/null
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
STICK="$WORK/stick"
mkdir -p "$STICK/meeting" "$WORK/saved"
for who in alice bob carol; do
    mkdir -p "$WORK/$who-home" "$WORK/$who-work" "$WORK/$who-pass"
done
# Made-up passphrases that belong to this trial and nothing else.
printf '%s\n' 'alice trial passphrase, made up' >"$WORK/alice-pass/pass"
printf '%s\n' 'bobs trial passphrase, made up!' >"$WORK/bob-pass/pass"
printf '%s\n' 'carols trial passphrase, made up' >"$WORK/carol-pass/pass"

# run <who> <sn arguments...>: sn in that person's container. Their passphrase file is /pass/pass.
run() {
    local who="$1"
    shift
    podman run --rm --network none \
        -v "$SN:/usr/local/bin/sn:ro" \
        -v "$WORK/$who-home:/home/sn" \
        -v "$WORK/$who-work:/work" \
        -v "$WORK/$who-pass:/pass:ro" \
        -v "$STICK:/stick" \
        -e SN_HOME=/home/sn -w /work \
        "$IMAGE" sn "$@"
}

# expect_ok <who> <sn arguments...>: runs it, keeps what it said in $OUT, and fails if it didn't exit 0.
expect_ok() {
    local who="$1"
    shift
    if OUT="$(run "$who" "$@" 2>&1)"; then :; else die "$who's sn $1 $2 exited with an error: $OUT"; fi
}

# expect_refused <who> <sn arguments...>: the same, but it must exit 1 (a refusal), not 0 and not a crash.
expect_refused() {
    local who="$1" status=0
    shift
    OUT="$(run "$who" "$@" 2>&1)" || status=$?
    [ "$status" -eq 1 ] || die "$who's sn $1 should have been refused (exit 1) but exited $status: $OUT"
}

number_of() { grep -m1 '^Safety number: ' <<<"$1" || true; }

say "Step 1: Alice and Bob each make a key, in their own containers."
expect_ok alice id new alice --passphrase-file /pass/pass
expect_ok bob id new bob --passphrase-file /pass/pass

say "Step 2: each makes a card for the other and leaves it in the shared folder, which stands in for meeting."
expect_ok alice card bob -o /stick/meeting/alice-for-bob.sncard
expect_ok bob card alice -o /stick/meeting/bob-for-alice.sncard

say "Step 3: each adds the other, and the script checks that both were shown the same safety number."
expect_ok alice contact add bob /stick/meeting/bob-for-alice.sncard --yes
ALICE_NUMBER="$(number_of "$OUT")"
expect_ok bob contact add alice /stick/meeting/alice-for-bob.sncard --yes
BOB_NUMBER="$(number_of "$OUT")"
[ -n "$ALICE_NUMBER" ] || die "Alice was shown no safety number."
[ "$ALICE_NUMBER" = "$BOB_NUMBER" ] || die "the safety numbers differ: Alice saw '$ALICE_NUMBER' and Bob saw '$BOB_NUMBER'."
say "Both saw the same: $ALICE_NUMBER"

say "Step 4: Alice sends Bob two files on the stick."
printf 'Some words that only Bob should read.\n' >"$WORK/alice-work/words.txt"
head -c 300000 /dev/urandom >"$WORK/alice-work/noise.bin"
expect_ok alice send --to bob --on /stick --passphrase-file /pass/pass words.txt noise.bin
ls "$STICK"/bundles/*.bundle >/dev/null 2>&1 || die "no bundle is on the stick."
cp "$STICK"/bundles/*.bundle "$WORK/saved/"

say "Step 5: Bob takes them, and the script checks the bytes are the same."
expect_ok bob take /stick --passphrase-file /pass/pass
GOT="$(find "$WORK/bob-home/received" -type f -name words.txt | head -n1)"
[ -n "$GOT" ] || die "Bob received no words.txt."
cmp "$GOT" "$WORK/alice-work/words.txt" || die "words.txt came out different."
cmp "$(dirname "$GOT")/noise.bin" "$WORK/alice-work/noise.bin" || die "noise.bin came out different."
if ls "$STICK"/bundles/*.bundle >/dev/null 2>&1; then die "the bundle was left on the stick after Bob took it."; fi

say "Step 6: Bob replies, and Alice takes it."
printf 'Thank you, Alice.\n' >"$WORK/bob-work/reply.txt"
expect_ok bob send --to alice --on /stick --passphrase-file /pass/pass reply.txt
expect_ok alice take /stick --passphrase-file /pass/pass
REPLY="$(find "$WORK/alice-home/received" -type f -name reply.txt | head -n1)"
[ -n "$REPLY" ] || die "Alice received no reply."
cmp "$REPLY" "$WORK/bob-work/reply.txt" || die "the reply came out different."

say "Step 7: a bundle copied back onto the stick is refused, because Bob has already taken it."
cp "$WORK/saved/"*.bundle "$STICK/bundles/"
expect_refused bob take /stick --passphrase-file /pass/pass
grep -q "opened this one before" <<<"$OUT" || die "Bob's refusal didn't say the bundle had been seen: $OUT"
[ "$(find "$WORK/bob-home/received" -type f -name words.txt | wc -l)" -eq 1 ] || die "the copy was taken a second time."
ls "$STICK"/bundles/*.bundle >/dev/null 2>&1 || die "a refused bundle was removed from the stick."

say "Step 8: Carol, who has exchanged no card with anyone, takes from the same stick and gets nothing; the bundles stay."
expect_ok carol id new carol --passphrase-file /pass/pass
BEFORE="$(ls "$STICK/bundles" | wc -l)"
expect_ok carol take /stick --passphrase-file /pass/pass
grep -q "for other people" <<<"$OUT" || die "Carol was not told the bundles were for other people: $OUT"
[ ! -d "$WORK/carol-home/received" ] || [ -z "$(find "$WORK/carol-home/received" -type f)" ] || die "Carol received a file."
[ "$(ls "$STICK/bundles" | wc -l)" -eq "$BEFORE" ] || die "Carol's take changed what is on the stick."

say "Step 9: Alice leaves Bob a blind bundle for the shared drop, which says nothing on the stick of whom it is for; Carol passes over it and Bob takes it."
printf 'Left in the drop, for Bob alone.\n' >"$WORK/alice-work/drop.txt"
rm -f "$STICK"/bundles/*.bundle
expect_ok alice send --drop --to bob --on /stick --passphrase-file /pass/pass drop.txt
grep -q "shared drop" <<<"$OUT" || die "Alice was not told the bundle was addressed to the shared drop: $OUT"
[ "$(ls "$STICK/bundles" | wc -l)" -eq 1 ] || die "the drop bundle is not the one bundle on the stick."
BOB_MAILBOX="$(awk 'NR==1 {print $1}' "$WORK/bob-home/mailboxes")"
[ -n "$BOB_MAILBOX" ] || die "Bob has no mailbox on record."
if grep -qF -- "${BOB_MAILBOX#dtn://sn/}" "$STICK"/bundles/*.bundle; then die "Bob's mailbox is written in the drop bundle."; fi
expect_ok carol take /stick --passphrase-file /pass/pass
grep -q "for other people" <<<"$OUT" || die "Carol was not told the drop bundle was for other people: $OUT"
grep -q "refused" <<<"$OUT" && die "Carol was refused a bundle that was not hers: $OUT"
[ "$(ls "$STICK/bundles" | wc -l)" -eq 1 ] || die "Carol's take changed what is on the stick."
expect_ok bob take /stick --passphrase-file /pass/pass
DROPPED="$(find "$WORK/bob-home/received" -type f -name drop.txt | head -n1)"
[ -n "$DROPPED" ] || die "Bob received no drop.txt."
cmp "$DROPPED" "$WORK/alice-work/drop.txt" || die "drop.txt came out different."
if ls "$STICK"/bundles/*.bundle >/dev/null 2>&1; then die "the drop bundle was left on the stick after Bob took it."; fi

say "The trial passed: two people with nothing but a stick sent, took, replied, refused a copy, left a stranger with nothing, and passed a blind bundle through the shared drop."
