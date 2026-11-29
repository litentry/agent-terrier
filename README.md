# Agent Terrier

Agent Terrier is an open-source agent platform with on-chain authorization, a shared Rust core, a command-line client and a web console.

Download the source and Linux ARM64 runtime archive from the [v0.1.0 release](https://github.com/litentry/agent-terrier/releases/tag/v0.1.0). Run the [local development quickstart](docs/wiki/quickstart.md) for contracts, owner login, scoped storage, Docker agents, local models and the website. The [audit CLI walkthrough](docs/wiki/local-audit.md) covers durable receipts, owner-signed commitments and shared decoding without a browser or model. Real-model tools, channel replies, authorized persistent knowledge and stateful restart have offline qualification. Browser checks cover CLI-approved sign-in, agent creation, chat, notes and interrupted-operation recovery using a virtual authenticator. The [qualification record](docs/wiki/qualification.md) pins the independently built source, image and measured scope.

## Development

Run these commands locally from the repository root:

```sh
python3 scripts/check-public.py
python3 -m unittest discover -s scripts/tests
cargo metadata --no-deps --format-version 1
cargo fmt --all -- --check
```

The console and browser display share the checked-in `design-system/` package, one root npm workspace/lockfile and a generated browser client. Use Node 24 or later for this workspace. Install `wasm-pack` and the `wasm32-unknown-unknown` Rust target first. Run locally from the repository root; the initial Rust build is cached for subsequent runs:

```sh
npm ci --ignore-scripts
python3 scripts/build-browser-core.py
npm --prefix apps/parent-control test
```

The component suite runs without a browser. Use `--release` when building the browser client for distribution. Both build modes remove personal source paths from the binary; run the privacy check again after generating artifacts.

The [local website guide](docs/wiki/local-website.md) covers building and serving the console with runtime backend selection and its remaining browser-acceptance limits.

Start with the [public wiki](https://github.com/litentry/agent-terrier/wiki) or its [canonical Home source](docs/wiki/Home.md).

See [architecture and ownership](docs/arch.md) and [contributing](CONTRIBUTING.md). Never use production wallet keys or credentials in development examples.

For contract development, install Python 3 and Foundry, then run locally from the repository root:

```sh
./terrier contracts setup
./terrier contracts test
```

See the fresh [contract development wiki source](docs/wiki/contract-development.md) for offline tests, focused checks and cache configuration.

The [local chain guide](docs/wiki/local-chain.md) covers `terrier chain start/deploy/status/logs/stop`, disposable signing identities, persistent restart and explicit deployment recovery. These commands deploy the actual contracts locally and retain their state across restart.

The [local owner guide](docs/wiki/local-owner.md) covers headless owner registration, device/delegate binding and grant revocation. The [local model guide](docs/wiki/local-models.md) covers `terrier models config/probe` and a reproducible macOS qualification with external networking blocked.

The [local storage guide](docs/wiki/local-storage.md) documents the isolated object service, its fast negative tests and explicit real-chain qualification. The explicit storage qualification covers real-chain, worker and CLI integration; the qualification record adds bounded browser-to-CLI checks.

The [local services guide](docs/wiki/local-services.md) covers `terrier services start/status/doctor/logs/stop`, real broker login, private persistent state and safe startup-failure cleanup. It uses the product binaries and keeps test orchestration separate.

The [local agent image guide](docs/wiki/local-agent-image.md) covers the shared plugin composition, reproducible image build, fast process checks and real-model qualification through an explicit local-service connection with container networking disabled. The supervised offline application check exercises the composed lifecycle and services.

The [local agent guide](docs/wiki/local-agents.md) covers protected `terrier agent spawn/archive/receipt/bridge` commands, structured completion receipts and real-chain/Docker qualification. Archive retains application data; pending or incomplete operations exit nonzero.

The [local manager guide](docs/wiki/local-manager.md) covers the lightweight terminal menu (`terrier manage`) and scriptable whole-backend start/status/doctor/logs/stop/restart (`terrier stack`). Both use the existing lifecycle controllers. The [generated CLI reference](docs/wiki/cli-reference.md) lists every public command and option.

## License

Apache-2.0 is the default project license. Existing Solidity and DSH licenses remain explicit exceptions; see [licensing](docs/wiki/licensing.md) and [NOTICE](NOTICE).
