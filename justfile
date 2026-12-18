# The gate. Runs with no network once the crates are fetched.
default: check

check:
    cargo fmt --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo clippy --workspace --all-targets --all-features -- -D warnings
    # Every feature, so the envelope and its GnuPG trial run (`secret`).
    cargo test --workspace --all-features
    cargo deny check
    scripts/no-network.sh

# The trial of `sn`: Alice, Bob and Carol in rootless Podman containers with no network, a stick between them (needs Podman).
trial:
    scripts/trial.sh

# A hostile drop: one good bundle on a stick with links, pipes, huge and sparse files, escape-code names, a flood of empty files and a
# bundles/ that points outside, against a release build of `sn` (no network, no containers). Every case must pass.
hostile:
    cargo build --release -p sneakernet-cli
    scripts/hostile-drop.sh target/release/sn

# Each fuzz target for 10 minutes (needs nightly and cargo-fuzz): `decode` is a bundle's bytes, `decode_part` is a QR part's text. CI runs this
# on main. Name one target to run only it.
fuzz seconds="600" target="":
    # The host target named, since a prebuilt cargo-fuzz otherwise builds for the target it was built for (musl in CI).
    for t in {{ if target == "" { "decode decode_part" } else { target } }}; do (cd fuzz && cargo +nightly fuzz run --target "$(rustc +nightly -vV | sed -n 's/^host: //p')" "$t" -- -max_total_time={{seconds}} -max_len=70000); done
