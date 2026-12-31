# Build actual service binaries and the same CSR assets that the isolated runner serves.
[doc("Build the standalone OAuth runner, real services and Web assets")]
oauth-scenario-build: (web-build "dist")
  cargo build --locked -p permesi -p genesis -p permesi-oauth-scenario

[doc("Run the full OAuth scenario suite on a disposable local Podman stack")]
oauth-scenario *args: oauth-scenario-build
  "{{root}}/target/debug/permesi-oauth-scenario" {{args}}

[doc("List stable OAuth scenario IDs without starting infrastructure")]
oauth-scenario-list:
  cargo run --locked -p permesi-oauth-scenario -- --list

[doc("Install the pinned Better Auth interoperability fixture dependencies")]
oauth-scenario-better-auth-setup:
  npm --prefix "{{root}}/tools/better_auth_interop" ci

[doc("Run only the two Better Auth interoperability cases on a disposable local Podman stack")]
oauth-scenario-better-auth *args: oauth-scenario-build oauth-scenario-better-auth-setup
  "{{root}}/target/debug/permesi-oauth-scenario" --case interop.better_auth_login --case interop.better_auth_state_reject {{args}}

# Gives new signing keys more time than Envoy keeps the old list there.
[doc("Write metrics as a machine through a real Envoy and vmagent on a disposable local Podman stack")]
oauth-scenario-machines *args: oauth-scenario-build
  "${CARGO_TARGET_DIR:-{{root}}/target}/debug/permesi-oauth-scenario" --case machines.gateway --permesi-bin "${CARGO_TARGET_DIR:-{{root}}/target}/debug/permesi" --genesis-bin "${CARGO_TARGET_DIR:-{{root}}/target}/debug/genesis" --signing-key-delay-seconds 15 {{args}}

[doc("Verify recovery guards, interruptions, restart SIGKILL, startup/deadline failures and isolation")]
oauth-scenario-harness-test *args:
  python3 -m unittest discover -s "{{root}}/tools/oauth_scenario/tests" -p '*_test.py'
  python3 "{{root}}/tools/oauth_scenario/tests/harness.py" {{args}}

# Release builds, because the clients compute password hashes; the raised budgets are per network, and all load has one address.
[doc("Measure sign-ins and token exchanges of one replica on a disposable local Podman stack")]
load-test *args: (web-build "dist")
  cargo build --locked --release -p permesi -p genesis -p permesi-oauth-scenario
  "${CARGO_TARGET_DIR:-{{root}}/target}/release/permesi-oauth-scenario" --case load.steady --permesi-bin "${CARGO_TARGET_DIR:-{{root}}/target}/release/permesi" --genesis-bin "${CARGO_TARGET_DIR:-{{root}}/target}/release/genesis" --auth-rate-limit-ip-attempts 100000 --auth-rate-limit-account-attempts 100000 --oauth-token-rate-ip-attempts 100000 --oauth-token-rate-client-ip-attempts 100000 {{args}}

# The same settings; the machines keep the default budgets, and every program has an address of its own.
[doc("Measure whether people notice a thousand machines, or a flood of wrong secrets, on a disposable local Podman stack")]
load-test-machines *args: (web-build "dist")
  cargo build --locked --release -p permesi -p genesis -p permesi-oauth-scenario
  "${CARGO_TARGET_DIR:-{{root}}/target}/release/permesi-oauth-scenario" --case load.machines --timeout-seconds 3600 --permesi-bin "${CARGO_TARGET_DIR:-{{root}}/target}/release/permesi" --genesis-bin "${CARGO_TARGET_DIR:-{{root}}/target}/release/genesis" --auth-rate-limit-ip-attempts 100000 --auth-rate-limit-account-attempts 100000 --oauth-token-rate-ip-attempts 100000 --oauth-token-rate-client-ip-attempts 100000 {{args}}
