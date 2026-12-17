# Sneakernet

Sneakernet is how n3xu5 messages and files travel when nobody is online: on a stick handed across a table, on paper, over a radio, or
over any link that comes and goes. It carries the same sealed messages n3xu5 does, and a carrier learns almost nothing from what they carry:
not who wrote it, not who it is for, not what it is.

This repository holds the first two parts of the suite:

- **`sneakernet-bundle`** (`crates/bundle`): the bundle. A strict profile of a BPv7 bundle (RFC 9171) with no sender, no reports, no
  fragments, a random mailbox as destination, a day instead of a clock time and one payload. `Bundle::decode` refuses, whole and by name,
  anything that is not exactly that, and checks the size before it parses a byte.
- **`sneakernet-folder`** (`crates/folder`): the folder bearer. A plain directory of bundles, each named by the SHA-256 of its bytes, with a
  `README.txt` anyone can read. Putting never overwrites; taking reads only plain files of a safe size and names everything else it
  leaves alone. Nothing is ever deleted.

Nothing here encrypts: the payload is whatever the caller hands in, in practice a sealed envelope (the next part of the suite).
Nothing here touches a network, and `just check` proves it.

## Read next

- [`SPEC.md`](SPEC.md): the bundle and the folder exactly as built, with a hex example.
- The reasons, the other bearers (QR and paper, radios, the internet and overlays) and the plan are in n3xu5's design,
  `docs/design/SNEAKERNET.md` in the n3xu5-rs repository.

## Building and checking

You need Rust 1.98 or newer, `just` and `cargo-deny`.

```
just check
```

runs the format check, clippy with warnings as errors, the tests (including property tests that `decode` never panics on any bytes),
`cargo deny check` (licences, advisories, and a ban on every networking crate) and `scripts/no-network.sh`.

`just fuzz` runs the `decode` fuzz target for ten minutes (nightly Rust and `cargo-fuzz`). CI does it on every push to `main`.

## Where `bp7` comes from

The bundle format is read and written with [`bp7`](https://github.com/dtn7/bp7-rs). Its CBOR library, `serde_cbor`, is unmaintained
(RUSTSEC-2021-0127), and parsing bytes from a stranger's stick is this suite's whole attack surface, so it uses a version of `bp7` moved to
`ciborium`. That change is offered upstream; until a release has it, `Cargo.toml` takes `bp7` from a checkout beside this one
(`../bp7-rs`, branch `ciborium`), and says what line to change once the fork is published.

## Licence

Either of the MIT licence ([`LICENSE-MIT`](LICENSE-MIT)) or the Apache licence, version 2.0 ([`LICENSE-APACHE`](LICENSE-APACHE)), at your
choice.
