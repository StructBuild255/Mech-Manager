# Mech-Manager (`:12010`)

Zero-dependency, FlowFuse-style industrial fleet orchestrator, WireGuard (`mech0`) trust broker, and cartridge version-control server for the **Mech-Studio** ecosystem.

## Architecture
- **Control Plane:** Listens on `0.0.0.0:12010` with zero live-loop dependency (if `Mech-Manager` is offline, all `Mech-Studio` PLC nodes continue deterministic cyclic execution uninterrupted).
- **Runtime:** Native Dlang (`ldc2`) compiled to `./mech_manager_server`, backed by SQLite in WAL mode (`mech_manager.db`, `0600`, gitignored).
- **Runtime Configuration:** Manager URL (`MECH_MANAGER_URL`), Git remote (`MECH_GIT_URL`), LAN scan prefix (`MECH_LAN_SUBNET`, auto-detected from the host's active default-route interface), HMAC tokens, and enrolled fleet nodes are stored at runtime in SQLite (`settings` & `fleet_nodes`) rather than hardcoded in source.
- **UI:** Pure vanilla HTML5/CSS/JS dark industrial console (`./ui/`).

## Build & Run
```bash
git clone https://github.com/StructBuild255/Mech-Manager.git
cd Mech-Manager
./build_mech_manager.sh
./mech_manager_server --port 12010
```

## Copyright & Licensing
Copyright (c) 2026 StructBuild255. All rights reserved.

Licensed under the GNU General Public License v3.0 (GPL-3.0).
See the [`LICENSE`](LICENSE) file in the repository root for the full license text (and [`NOTICE`](NOTICE)).

Separate commercial OEM licensing and integration inquiries:
StructBuild255 <structbuild255@proton.me>
[https://github.com/StructBuild255](https://github.com/StructBuild255)
