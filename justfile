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

# The fuzz target for 10 minutes (needs nightly and cargo-fuzz). CI runs this on main.
fuzz seconds="600":
    # The host target named, since a prebuilt cargo-fuzz otherwise builds for the target it was built for (musl in CI).
    cd fuzz && cargo +nightly fuzz run --target "$(rustc +nightly -vV | sed -n 's/^host: //p')" decode -- -max_total_time={{seconds}} -max_len=70000
