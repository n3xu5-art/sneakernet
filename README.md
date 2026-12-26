# Sneakernet

Sneakernet is how n3xu5 messages and files travel when nobody is online: on a stick handed across a table, on paper, over a radio, or
over any link that comes and goes. It carries the same sealed messages n3xu5 does, and a carrier learns almost nothing from what they carry:
not who wrote it, not who it is for, not what it is.

This repository holds the first parts of the suite:

- **`sneakernet-bundle`** (`crates/bundle`): the bundle. A strict profile of a BPv7 bundle (RFC 9171) with no sender, no reports, no
  fragments, a random mailbox as destination, a day instead of a clock time and one payload. `Bundle::decode` refuses, whole and by name,
  anything that is not exactly that, and checks the size before it parses a byte. `Bundle::from_network` reads one that ordinary Bundle Protocol
  nodes passed on, and gives back exactly what was sent.
- **`sneakernet-folder`** (`crates/folder`): the folder bearer. A plain directory of bundles, each named by the SHA-256 of its bytes, with a
  `README.txt` anyone can read. Putting never overwrites; taking reads only plain files of a safe size and names everything else it
  leaves alone. Nothing is ever deleted.

- **`sneakernet-seal`** (`crates/seal`): the envelope, and the keys that make and open it. One OpenPGP message, signed and sealed, every
  one the same shape and padded to a fixed set of sizes, so that a carrier can tell neither who it is for nor how many.
- **`sneakernet-qr`** (`crates/qr`): the QR and paper bearer. A bundle or a contact card as a stream of QR codes that a camera can read in any
  order and with some missing (Uniform Resources, with fountain codes), or as printed pages with the same codes and the words under each, and
  back. Nothing leaves your machine to do it.
- **`sneakernet-cli`** (`crates/sn`): the program, `sn`. Two people make a key each, trade contact cards, check a safety number together, and
  then send and take files by a stick, or any folder.

Nothing here touches a network, and `just check` proves it.

## Getting `sn`

Each release on GitHub (https://github.com/n3xu5-art/sneakernet/releases) has `sn` for Linux and macOS, on x86-64 and ARM, with
`SHA256SUMS` to check an archive against before you run it. `sn` is Unix-only for now; on Windows, use it inside WSL. Or build it:

```
cargo install --git https://github.com/n3xu5-art/sneakernet sneakernet-cli
```

`.github/workflows/release.yml` builds the releases: by hand it only builds, and a `v*` tag publishes.

## Using `sn`

```
sn id new "Your Name"                  # a key, with a passphrase you type twice
sn card bob                            # a card for Bob: a fresh mailbox only he is told
sn contact add bob bob-card.sncard     # read his card; both read out the safety number; say yes if it matches
sn send --to bob --on /media/stick report.pdf
sn send --drop --to bob --on /media/stick report.pdf   # for a dead drop: the stick doesn't say whom it is for, not even a mailbox
sn take /media/stick                   # what is meant for you goes in a new folder under your store
```

A bundle or a card can also go by QR code or paper, with no stick:

```
sn qr write bundle-file.bundle out    # frames/ (pictures of codes), pages.pdf to print, pages.txt of the words under each code
sn qr show bundle-file.bundle         # or play the codes in the terminal, for another machine's camera (Enter stops)
sn qr read out/frames --into /tmp/drop   # pictures back to a bundle; then: sn take /tmp/drop
sn qr read --typed pages.txt --into /tmp/drop   # or from the words under the codes, typed or copied
sn card bob --qr bob-card-codes       # the same for a card; sn qr read ... saves it, then sn contact add
```

A message may be at most 64 KiB, so a bundle of a small file or a note goes this way and a large one goes on a stick.

Over somebody's Bundle Protocol network (RFC 9171), a file from a stick's `bundles` folder can be handed to any node as it is. Where it comes out,
`receive` takes off what the network put on it and gives back the file that was sent:

```
sn receive from-the-node.bundle --into /tmp/drop   # then: sn take /tmp/drop
```

Your files are kept in `$SN_HOME`, or else your data folder (`~/.local/share/sneakernet`). Every key is shown with "Not yet post-quantum.".
`SPEC.md` §5 and §6 say exactly what a card, the safety number and each command are, and §7 the QR and paper bearer.

## Read next

- [`SPEC.md`](SPEC.md): the bundle and the folder exactly as built, with a hex example.
- The reasons, the other bearers (QR and paper, radios, the internet and overlays) and the plan are in n3xu5's design,
  `docs/design/SNEAKERNET.md` in the n3xu5-rs repository.

## Building and checking

You need Rust 1.98 or newer, `just` and `cargo-deny`.

```
just check
```

runs the format check, clippy with warnings as errors, the tests (including property tests that `decode` never panics on any bytes, and
the pictures and PDFs of the QR bearer drawn and read back, which need poppler-utils and qpdf installed; without them those tests say they skipped),
`cargo deny check` (licences, advisories, and a ban on every networking crate) and `scripts/no-network.sh`.

`just trial` builds `sn` and runs Alice, Bob and Carol in three rootless Podman containers with no network and a stick between them
(`scripts/trial.sh`; it needs Podman, and says so plainly if it is missing). CI runs it too.

`just hostile` puts one good bundle on a stick beside everything a stranger could leave there (links out, pipes, an 8 GiB sparse file,
names with escape codes, ten thousand empty files, a `bundles/` that is a link) and checks `sn` neither hangs, crashes, reads or writes
outside the stick, nor loses the good bundle (`scripts/hostile-drop.sh`). CI runs it after the trial.

`just fuzz` runs the `decode` and `decode_part` fuzz targets for ten minutes each (nightly Rust and `cargo-fuzz`); `just fuzz 300 decode_part` runs
one of them for five. CI does it on every push to `main`.

## Where `bp7` comes from

The bundle format is read and written with [`bp7`](https://github.com/dtn7/bp7-rs). Its CBOR library, `serde_cbor`, is unmaintained
(RUSTSEC-2021-0127), and parsing bytes from a stranger's stick is this suite's whole attack surface, so it uses a version of `bp7` moved to
`ciborium`. That change is offered upstream; until a release has it, `Cargo.toml` takes `bp7` from a checkout beside this one
(`../bp7-rs`, branch `ciborium`), and says what line to change once the fork is published.

## Licence

Either of the MIT licence ([`LICENSE-MIT`](LICENSE-MIT)) or the Apache licence, version 2.0 ([`LICENSE-APACHE`](LICENSE-APACHE)), at your
choice.
