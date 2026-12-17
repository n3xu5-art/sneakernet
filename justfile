# The gate. Runs with no network once the crates are fetched.
default: check

check:
    cargo fmt --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace
    cargo deny check
    scripts/no-network.sh

# The fuzz target for 10 minutes (needs nightly and cargo-fuzz). CI runs this on main.
fuzz seconds="600":
    cd fuzz && cargo +nightly fuzz run decode -- -max_total_time={{seconds}} -max_len=70000
