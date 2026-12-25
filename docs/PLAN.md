# TunnelHop v1 — development plan

**Type:** feature
**Spec:** [`docs/SPEC.md`](SPEC.md) is the source of truth for behaviour, formats and security
rules. This plan says what to build, in what order, and how each step is proven.
**Environment:** [`docs/DEVELOPMENT.md`](DEVELOPMENT.md) covers the Windows PC, the Hyper-V test
VM and the safety rules for live tests.

Resume with `/gku:implement docs/PLAN.md --continue`, which picks up at the first unticked
step. Progress is recorded in this file and committed with each step.

## Summary
- **Done (on macOS, merged to `main`):** the platform-independent core `th-core`, covering
  bundle import, config sanitizers, the rotation engine and the IPC protocol, plus OpenVPN
  credential handling and the change-the-IP rotation rule. It's tested on Linux and Windows CI.
- **Next (on a Windows PC):** the privileged service, the WireGuard and OpenVPN drivers, the
  WFP kill-switch, wiring it all to the engine, then the Tauri UI and the installer
  (steps 10–19).
- **Biggest risk:** the WFP kill-switch. A bug either leaks traffic or leaves the machine
  offline. Its filters are persistent by design, so every kill-switch and leak test runs in
  the Hyper-V test VM, never on the host (see DEVELOPMENT.md).

## Design notes for the remaining work

These complement the spec with implementation choices it doesn't make.

### Layout still to create
```
crates/th-service/            # Windows only (cfg(windows)); stub main elsewhere
  src/main.rs                 # `th-service run|install|uninstall|disengage`
  src/svc.rs                  # windows-service control handler (STOP, PRESHUTDOWN)
  src/pipe.rs                 # named pipe server \\.\pipe\tunnelhop, SDDL-restricted
  src/store.rs                # %ProgramData%\TunnelHop, ACLs, DPAPI secrets, settings.json
  src/runtimes.rs             # locate wireguard.exe / openvpn.exe, check minimum versions
  src/drivers/wireguard.rs    # WireguardDriver
  src/drivers/openvpn.rs      # OpenvpnDriver
  src/drivers/ovpn_mgmt.rs    # management protocol client (cross-platform, fake-server tests)
  src/killswitch.rs           # WFP provider/sublayer, persistent filters
  src/probe.rs                # HTTPS IP probe (reqwest + rustls)
  src/orchestrator.rs         # rotation engine + drivers + kill-switch + timers + pipe events
app/                          # Tauri v2 + Svelte 5 + Vite, runs unelevated
test-infra/                   # WireGuard + OpenVPN test servers (docker compose, in Docker Desktop on the PC)
docs/TESTING.md               # the full manual acceptance procedure (step 19)
```

### Service
- `th-service.exe` runs as LocalSystem, start type automatic. It owns tunnels, the kill-switch,
  timers, bundles and secrets.
- Pipe SDDL `D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x12019b;;;IU)`: interactive users get
  read and write without `FILE_CREATE_PIPE_INSTANCE` (step 11 ruling). Requests are validated with
  `th_core::ipc::Request::validate` before anything else.
- Storage under `%ProgramData%\TunnelHop\` with an ACL granting only SYSTEM and Administrators
  full control (SPEC §2.3). Secrets are DPAPI blobs from `CryptProtectData`, LocalSystem scope.
- Imports arrive as bytes over the pipe (`ImportBundle`); the service never opens a path the UI
  names.

### Kill-switch (WFP)
- A fixed provider GUID and a fixed sublayer GUID. Every filter is `FWPM_FILTER_FLAG_PERSISTENT`.
- `engage(endpoints)` at `ALE_AUTH_CONNECT_V4/V6` and `ALE_AUTH_RECV_ACCEPT_V4/V6`:
  - Permit loopback, DHCPv4 (UDP 67/68), DHCPv6 (UDP 546/547), ICMPv6 NDP types 133–137,
    and each endpoint's IP, port and protocol.
  - Block everything else. Permits at weight 15, the block at 0, inside our sublayer.
- `allow_interface(luid)` / `revoke_interface(luid)` add and remove the permit for a tunnel
  interface. `disengage()` deletes everything in our sublayer.
- On start, if filters exist and no tunnel is up, keep them and report `Blocked`.
- **Dev builds only:** a safety timer that disengages after 120 s unless the test confirms it
  should stay (see step 13). It must not exist in release builds, and CI checks that.

### Drivers
- Specified in SPEC §4.2 (WireGuard) and §4.3 (OpenVPN). Implementation notes:
  - WireGuard: `ConvertInterfaceAliasToLuid(<tunnel name>)` after the service reaches
    `SERVICE_RUNNING`. `Endpoint` in the copied config is rewritten to the resolved IP.
  - OpenVPN: spawn with `CREATE_SUSPENDED`, assign to the Job Object, then resume. Map
    `>STATE:` `CONNECTED` to up (the LUID from the reported local IP), `RECONNECTING` to
    reconnecting, and `EXITING` to down.

### Wiring the engine (step 14)
- Call `Rotator::set_entry_hosts` from `ImportedBundle.endpoints` (hosts as written).
- Call `Rotator::set_missing_credentials` from the credential store: profiles in
  `needs_credentials` that have no stored secret.
- Emit `Event::Alert` when `Status.ip_changed == Some(false)` ("the public IP did not change")
  and when a rotation ends `Blocked`.
- Probe URLs are configurable (`settings.json` → `probe_urls`), so tests can use the lab's
  "what's my IP" endpoints.

## Acceptance criteria

- [x] `cargo test -p th-core` passes on Linux and on `windows-latest` CI.
- [x] Hostile zips are refused and leave nothing under the bundle root: `../` paths, absolute
  paths, symlinks, duplicate names, more than 500 entries, a ratio over 100, more than 50 MB,
  a missing profile file, an unknown manifest field, or Windows-reserved names.
- [x] `.ovpn` script, plugin and file directives are refused with file and line, including
  quoted, escaped and chunk-split variants. So are WireGuard hook keys.
- [x] After import, no plaintext `auth.txt` exists on disk, and `bundles\`, `tunnels\` and
  `secrets\` are unreadable by a standard user (`icacls` shows SYSTEM and Administrators only).
- [x] The UI runs without elevation: Task Manager's "Elevated" column shows No, and no UAC
  prompt appears at launch or on connect.
- [x] Two bundles that both contain `wireguard/ua-kyiv-01.conf` import, and each connects
  under its own `WireGuardTunnel$th-…` service.
- [x] During 20 consecutive "Rotate Now" switches in the test VM, a packet capture on its
  network adapter shows **zero** packets other than to the VPN server endpoints, DHCP and
  NDP, across WireGuard→OpenVPN and OpenVPN→WireGuard switches.
- [x] If `th-service.exe` is killed mid-rotation, traffic stays blocked. After a restart the
  service reconnects or offers "Disconnect & unblock", and leaves no stray
  `WireGuardTunnel$th-*` or `openvpn.exe`.
- [x] The OpenVPN management port refuses a client without the password, and the port differs
  between two consecutive connects.
- [x] A one-profile bundle rotates by reconnecting that profile (engine level).
- [x] When all candidates fail, the state is `Blocked`, the tray shows an alert, and no traffic
  leaves the adapter.
- [x] An OpenVPN profile with a bare `auth-user-pass` (Proton) imports, is reported as needing
  credentials, and is never picked for rotation until they are set. After the UI asks once
  and stores them via DPAPI, the profile connects. (The engine part is done.)
- [ ] A timer or manual rotation that keeps the same public IP tries another candidate,
  preferring a different entry. If none changes it, it stays connected and the tray says the
  IP did not change. (The engine part is done.)
- [x] A rotation interval set in the tray survives a service restart and overrides the
  manifest's `interval_minutes`.
- [x] Tray "Exit" and the NSIS uninstall both leave no tunnel services, no filters under our
  provider (`netsh wfp show filters`), and working internet.
- [ ] `wireguard.exe` < 0.5.3 or `openvpn.exe` < 2.6 shows as "runtime too old" in the UI, and
  that protocol is disabled.
- [x] The release build contains no dev-only safety timer or SSH exception (CI check).

## Steps

Test order: build-then-cover, with each step's tests landing in the same commit. One branch per
step (or per closely related pair), opened as a PR against `main`.

### M0–M1: core (done on macOS)
1. [x] Repo, spec rewrite, `docs/manifest.schema.json`.
2. [x] Cargo workspace (edition 2024, toolchain 1.99) and CI (Linux: `th-core`; Windows:
   workspace).
3. [x] Manifest model and validation (`crates/th-core/src/manifest.rs`).
4. [x] Safe zip import with staging (`crates/th-core/src/bundle.rs`).
5. [x] OpenVPN and WireGuard sanitizers (`crates/th-core/src/sanitize/`).
6. [x] Tunnel names (`crates/th-core/src/tunnel_name.rs`).
7. [x] Driver trait and test doubles (`crates/th-core/src/driver.rs`, `src/testing.rs`).
8. [x] Rotation engine (`crates/th-core/src/rotation.rs`).
9. [x] IPC protocol (`crates/th-core/src/ipc.rs`).

### M2: service skeleton + WireGuard
10. [x] The Windows service shell: `run`/`install`/`uninstall`/`disengage`, the control
    handler, the ACL'd store and DPAPI, runtime discovery and version checks, and logging.
    - Also: store OpenVPN credentials per bundle and profile from `SetCredentials`, and
      report `has_credentials` per profile.
    - Also (step 26): `Secret` wipes its memory on drop (`zeroize`).
    - Create: `crates/th-service/src/{svc.rs,store.rs,runtimes.rs}`
    - Modify: `crates/th-service/src/main.rs`
    - Test: unit tests for version parsing and the credential store's key layout. In the
      test VM: `th-service install`, `sc query TunnelHop` shows RUNNING, and `icacls` on
      `%ProgramData%\TunnelHop` matches.
    - **Landed (2026-10-07), VM check pending:** `crates/th-service` is now a library plus
      `main.rs`, with `svc.rs` (SCM registration, STOP/PRESHUTDOWN, restart on crash),
      `store.rs` (layout, ACLs, `settings.json`), `credentials.rs` (DPAPI store,
      `has_credentials`), `runtimes.rs`, `logging.rs`, and `win.rs` (every `unsafe` Win32
      call). `Secret` and `Credentials` in `th-core` are zeroized on drop. 130 tests pass on
      the PC; `th-service runtimes`, `run` from a console, and an unelevated `install` behave.
    - **Proven in `th-test` (2026-10-07, Windows 11 Home 26300):** `install` gives a RUNNING,
      automatic LocalSystem service with the restart actions and the non-crash flag set;
      `icacls` shows SYSTEM and Administrators on the store and the restricted entries on
      `secrets\`; the pipe opens; STOP and start work; `vm.ps1 test lib -AsSystem` passes
      (`prepare` replaces a planted junction); an administrator cannot read a credential file
      SYSTEM wrote; `uninstall` removes the service, the data and the pipe. The first run found
      the C runtime DLL missing and `uninstall` unable to delete `secrets\` (both fixed).
11. [x] The named pipe server with SDDL, dispatching `th_core::ipc` requests.
    - Create: `crates/th-service/src/pipe.rs`, `crates/th-service/tests/pipe.rs`
      (`#[cfg(windows)]`)
    - Test: on Windows CI, connect as the runner user and do a `Ping` round-trip; a request
      that fails `validate` gets `Response::Error`.
    - **Landed (2026-10-07):** `pipe.rs` (`Listener`, the `Handler` trait, `pipe::connect` for
      clients) and `tests/pipe.rs` (10 tests: ping, validation before the handler, wrong
      version, request before hello, second hello, malformed line, events to every client,
      name squatting, shutdown), plus a unit test that pins the pipe's DACL. The service opens
      the pipe at start; until step 14 its handler answers `GetStatus` and refuses the rest.
12. [x] WireguardDriver: connect, disconnect, status and reconcile. Also the test servers and
    the VM helper.
    - Create: `crates/th-service/src/drivers/{mod.rs,wireguard.rs}`,
      `test-infra/docker-compose.yml`, `test-infra/README.md`, `scripts/vm.ps1`
    - Test servers (DEVELOPMENT.md §4):
      - two WireGuard servers and one OpenVPN server, each with its own tunnel subnet;
      - a "what's my IP" HTTP endpoint on each tunnel-side address;
      - a script that writes matching client configs into `test-infra/out/` (add it to
        `.gitignore`).
    - `scripts/vm.ps1`: build, copy into `th-test` over PowerShell Direct, run a test,
      checkpoint, restore.
    - Test: unit tests for the config-copy `Endpoint` rewrite. In the test VM:
      `cargo test -p th-service --test wg_live -- --ignored` against the test servers
      (connect, service RUNNING, disconnect, service gone).
    - **Landed (2026-10-07), live check pending:** `drivers/wireguard.rs`, `tests/wg_live.rs`,
      `test-infra/` (Dockerfile, compose, `gen.sh`, `server.sh`, `whatsmyip.py`) and
      `scripts/vm.ps1`. The unit tests pass on the PC. The test servers run in Docker Desktop
      on the PC and were checked with clients in containers: all three tunnels connect, and
      the probe tells them apart.
    - **Proven in `th-test` (2026-10-07):** `wg_live` passes against `wg-a` (connect, RUNNING,
      interface, reconcile reads the endpoints back, reconnect over a leftover, disconnect
      twice). From the VM the probe at `http://198.18.77.2:8080/` answers `172.31.77.1` with no
      tunnel, `.11` through `wg-a`, `.12` through `wg-b` and `.13` through `ovpn`, and traffic
      reaches the internet through the WireGuard tunnels.

### M3: kill-switch + live rotation (test VM only)
13. [x] The WFP kill-switch: engage, allow/revoke interface, disengage and reconcile, all
    persistent. Plus the dev-build safety timer.
    - Create: `crates/th-service/src/killswitch.rs`
    - Modify: `crates/th-service/src/main.rs` (`disengage` calls `KillSwitch::disengage`)
    - Safety timer: behind a `dev-safety` Cargo feature, off by default. When on, an engage
      not confirmed within 120 s is disengaged automatically. CI builds the release
      configuration and fails if the feature's marker symbol is present.
    - Test (`killswitch_live`, `--ignored`, in the VM, after a checkpoint):
      - after engage, `curl https://example.com` fails while a TCP connect to a test-server
        endpoint succeeds;
      - after disengage, curl works;
      - kill the process while engaged, restart, and the filters still exist;
      - with `dev-safety`, an unconfirmed engage lifts by itself.
    - Open question to settle here: how our filters arbitrate with WireGuard's own
      kill-switch sublayer when both are active (SPEC assumes a block in any sublayer wins).
    - **Landed and proven in `th-test` (2026-10-07):** `killswitch.rs` (the rule set as plain
      data with unit tests, and `WfpKillSwitch`, which implements the engine's `KillSwitch`
      trait), `tests/killswitch_live.rs`, `th-service disengage`, and the CI marker check. In
      the VM: while engaged only a permitted endpoint is reachable, and the internet, DNS and
      the LAN are blocked; engaging again replaces the endpoint set; a WireGuard tunnel carries
      traffic only while its interface is allowed; a block from a process that aborted
      survives, and `th-service disengage` lifts it; with `dev-safety`, an unconfirmed engage
      lifts itself and a confirmed one stays; afterwards `netsh wfp show filters` lists
      nothing under TunnelHop's provider. Settled: see "Kill-switch and WireGuard's own" below.
14. [x] IP probe and orchestrator wiring: the rotation engine with real drivers and kill-switch,
    timers, settings overrides, and pipe events (see "Wiring the engine" above).
    - The probe URLs come from `settings.json` (`probe_urls`), defaulting to ipify then ipinfo.
      Tests point them at the test servers' "what's my IP" endpoints, because the lab's
      public address is the same with or without a tunnel (DEVELOPMENT.md §4).
    - A small CLI over the pipe (`th-service ctl rotate-now`, `status`, `import <zip>`) so the
      leak test can drive the service without the UI.
    - Create: `crates/th-service/src/{probe.rs,orchestrator.rs}`
    - Modify: `crates/th-service/src/pipe.rs` (route `Connect`/`RotateNow`/`SetAutoRotate`/
      `SetInterval`/`Disconnect`/`Shutdown`/`SetCredentials`/`ImportBundle` to the
      orchestrator)
    - Test: the leak test in the VM (`pktmon` over 20 rotations, WireGuard only; procedure in
      DEVELOPMENT.md).
    - **Landed and proven in `th-test` (2026-10-07):** `probe.rs`, `orchestrator.rs` (generic,
      10 tests with th-core's doubles), the service running it, `th-service ctl`,
      `bundle::open` in th-core, test bundles from `gen.sh`, and `scripts/leak-test.ps1`.
      In the VM, through the installed service and `ctl`: import, select and connect, then
      rotations alternate between `wg-a` and `wg-b` with the probe seeing `172.31.77.11` and
      `.12`, and disconnect leaves no tunnel and no block. The leak test over 20 rotations:
      **0 frames sent by the VM outside the tunnel** (4,144 of 4,256 captured frames were
      WireGuard; the rest ARP and one inbound TCP reset from outside).

### M4: OpenVPN
15. [x] The management protocol client: auth, `state on`, `hold release`, `>STATE`/`>PASSWORD`
    parsing, and `signal SIGTERM`.
    - Also: escape username and password for the `username`/`password` commands, so quotes
      and backslashes can't break the line.
    - Create: `crates/th-service/src/drivers/ovpn_mgmt.rs`, `crates/th-service/tests/ovpn_mgmt.rs`
    - Test: cross-platform, against a fake TCP server replaying transcripts: wrong password,
      a state sequence, a password prompt (with quotes and backslashes in the credentials),
      and a server-side close.
    - **Landed (2026-10-07):** `drivers/ovpn_mgmt.rs` (a line parser plus the session) and
      `tests/ovpn_mgmt.rs`: 8 transcript tests, the four the plan names plus a port that never
      asks for a password (not ours), a notification arriving between a command and its answer,
      a refused command whose error carries no credential, and an endless line. Also
      `tests/ovpn_mgmt_live.rs`, run in `th-test` against the real OpenVPN 2.7.7 and the lab
      server: login, hold release, CONNECTED with a `10.77.3.x` address in about a second,
      then SIGTERM, a clean exit within 15 s, and no route left behind.
16. [x] OpenvpnDriver: random port and password file, Job Object spawn, credentials from
    DPAPI, the teardown timeout, and reconnect grace.
    - Create: `crates/th-service/src/drivers/openvpn.rs`
    - Modify: `crates/th-service/src/orchestrator.rs` (register the driver by protocol)
    - Test: `ovpn_live` (`--ignored`) in the VM against the test servers, then the leak test
      again with mixed-protocol rotation.
    - Note from step 12: a *killed* `openvpn.exe` leaves its routes (`0.0.0.0/1` and
      `128.0.0.0/1` through the dead tunnel, and a host route to the server). Stop it through
      the management interface; on reconcile after a crash, remove routes whose next hop is a
      tunnel that no longer exists.
    - Note from step 15: the management port is a local TCP port, so another local process could
      bind it first and pose as OpenVPN, and the client would then hand it the VPN credentials
      when it asks. Before connecting, check that the listening socket on that port belongs to
      the `openvpn.exe` the driver started (`GetExtendedTcpTable` gives the owning process).
    - **Landed (2026-10-07):**
      - `drivers/openvpn.rs`, registered in `svc.rs`. The orchestrator already picks drivers by
        protocol, so it needed no change.
      - `rewrite_remotes`/`installed_remotes` in th-core's OpenVPN sanitizer.
      - Job, resume, listener-owner, address, interface and route helpers in `win.rs`.
      - `tests/ovpn_live.rs`: connect and disconnect; credentials (none, wrong, right with a
        quote and a backslash); the crash cleanup. Passed three runs in a row from a restored VM.
      - The lab server now checks `th-test-user` but still admits certificate-only clients.
      - The mixed leak test: 20 rotations, public IPs `.11` ×8, `.12` ×7, `.13` ×5, and
        **0 frames sent by the VM outside the tunnel**.
    - **Found along the way:**
      - A second `hold release` raced OpenVPN's credential prompt; `start()` now consumes the
        startup hold.
      - CONNECTED arrives while the tunnel address is still tentative (about 2 s), so the
        driver waits until it is usable.
      - Step 14's `Running::stop` panicked on every service stop ("no reactor running"), so
        the service never disconnected or lifted the block before exiting; the SCM restarted
        it. Fixed, and panics are now logged.
    - **Correction to step 12's note:** with the data-channel-offload adapter, a killed OpenVPN's
      `0.0.0.0/1` and `128.0.0.0/1` go with the adapter. What stays is the host route to the
      server, on the physical interface. The crash test asserts exactly that.

### M5: UI + installer
17. [x] The Tauri app shell: pipe client, tray menu, close-to-tray, and autostart.
    - Create: `app/` (`npm create tauri-app@latest`, Svelte + TS),
      `app/src-tauri/src/{pipe_client.rs,tray.rs}`
    - Modify: `Cargo.toml` (add `app/src-tauri` to the workspace)
    - Test: in the VM, by hand: every tray item works, and the UI process is not elevated.
    - **Landed (2026-10-07):**
      - `app/` (Tauri 2, Svelte + TypeScript) as the workspace member `th-app`.
      - `pipe_client.rs`: connects through `th_service::pipe::connect` (owner-verified),
        reconnects every 2 s, and answers requests at once while the service is down. Tested
        against a real pipe served by the service's own listener.
      - `tray.rs`: SPEC §5's menu.
      - The window (asked for after the first look): the tray's controls in Fluent 2
        (`@fluentui/web-components`), following Windows' light/dark mode.
      - Close-to-tray, a single instance, and alerts as notifications.
      - Autostart: switched on once, at first run, and started hidden.
      - CI builds the frontend before the workspace.
    - **Checked in `th-test` by hand:** the app runs unelevated (started with the user's
      limited token, from `C:\Program Files\TunnelHop`). Every tray item and window control
      worked, and the window followed the service live, including after a service restart.
    - **Also from the first look:** the default interval is now 60 minutes, and the menus offer
      15 min, 30 min, 1 h, 2 h and 4 h. Steps 27 and 28 were added.
18. [x] The dashboard and import: drag-and-drop or picker, bytes over the pipe, the error list.
    - Also: when `Imported.needs_credentials` is non-empty, ask once for a username and
      password for all of them. The profile list marks any profile still waiting, with an
      action to set them.
    - Also (asked after step 17's first look): Connect / Rotate Now / Disconnect & unblock in the
      window, and Connect on a profile picked from the list. The service already takes all
      of them (`Connect { profile_id }`, `RotateNow`, `Disconnect`); this is UI only.
    - Every error from the service shows in the window (SPEC §5).
    - Create: `app/src/routes/Dashboard.svelte`, `app/src/lib/Import.svelte`, `app/src/lib/ipc.ts`
    - Test: `npm run check`, plus importing good and hostile bundles in the VM.
    - **Landed (2026-10-10):**
      - Rust: `import.rs` (reads the picked or dropped file, with size and type checks before
        reading), and the `import_bundle`, `select_bundle` and `set_credentials` commands.
      - Page: `lib/ipc.ts` (typed commands), `lib/Servers.svelte` (the list, with Connect,
        "Needs sign-in" and "Unavailable"), `lib/Credentials.svelte` (the dialog), and the
        import with its messages in `routes/+page.svelte`.
      - Ruling: the dashboard stays in `+page.svelte` (the window has one page), and the import
        is a few functions there rather than its own component; the list and the dialog are
        the parts that earned a file. Cost if wrong: a file is split later.
      - Ruling: an import while connected does not switch bundles by itself, because
        switching disconnects first, which lifts the block. The window offers "Switch now".
        Cost if wrong: one extra click.
      - Lab: `test-infra/bundles.py` builds the test bundles, with two new ones:
        `bundle-auth.zip` (needs credentials) and `bundle-hostile.zip` (must be refused).
    - **Checked in `th-test`, driving the app by keyboard:**
      - `bundle-hostile.zip` is refused with its three errors by file and line (`PostUp`,
        `script-security`, `up`).
      - `bundle-auth.zip` imports, becomes active, and opens the credentials prompt.
      - The lab password (with a quote and a backslash) saved from the dialog connects
        "Lab OpenVPN (sign-in)": public IP `172.31.77.13`.
      - Importing while connected keeps the tunnel and offers "Switch now".
      - Exit disconnects and lifts the block.
    - Found on the way: Enter did not save the dialog (Fluent's inputs sit in a shadow root, so
      the form never submits by itself); fixed.
    - Not checked by me: drag-and-drop, which needs a mouse.
27. [x] Bundle management: list, switch and delete installed bundles (SPEC §3.5).
    - Landed: `bundle::installed` and `bundle::remove` in th-core; `ListBundles`,
      `DeleteBundle` and the 20-bundle cap in the orchestrator; `ctl bundles` and
      `ctl delete`; the app's `list_bundles` and `delete_bundle` commands; `Bundles.svelte`
      and `Confirm.svelte` in the window. "Import bundle…" moved to the Bundles heading.
    - Ruling: a bundle that no longer opens is still listed, as "Damaged bundle" with no
      servers, so that it can be deleted. Cost if wrong: one odd row.
    - Ruling: a delete removes the credentials before the files, so a failure halfway leaves
      a bundle that is still listed, never secrets for a bundle nobody can see.
    - Ruling: Switch from the list asks first only while a tunnel or the block is up; Delete
      always asks.
    - Checked in `th-test` by keyboard: deleting a bundle not in use left the tunnel up;
      Switch while connected asked, then disconnected and switched; deleting the bundle in
      use while connected disconnected, lifted the block and left no bundle active, with its
      files and credentials gone. Found there: a confirmed question was dropped before it
      ran; fixed.
    - Not checked in the VM: the cap (covered by an orchestrator test), and a damaged bundle.
    - Noticed, not changed: two bundles with the same name can only be told apart by their
      server count.
    - IPC: `ListBundles` (every bundle, the active one marked) and `DeleteBundle { bundle_id }`.
      Deleting the active bundle disconnects first. At most 20 installed; a 21st import is
      refused. Settles `.tasks/feature-orchestrator-followups.md` item 1.
    - UI: the bundles list with Switch and Delete (with a confirmation).
    - Modify: `crates/th-core/src/ipc.rs`, `crates/th-service/src/orchestrator.rs`,
      `crates/th-service/src/credentials.rs` (`remove_bundle`, already there), the dashboard.
    - Test: orchestrator tests for list, delete (active and not), and the cap; in the VM, switch
      and delete through the UI.
28. [x] Edit a bundle's servers: add `.conf`/`.ovpn` files, remove profiles (SPEC §3.5).
    - Landed: `th-core/src/edit.rs` (ids from file names, the deterministic rebuild);
      `AddProfiles`/`RemoveProfiles` and `ProfileFile` in the IPC; `Orchestrator::edit` and
      `swap_active`; `Rotator::hand_over`; `CredentialStore::carry_over`; `ctl add` and
      `ctl remove`; the app's `choose_servers`, `add_servers`, `remove_servers`;
      `AddServers.svelte`, Remove in `Servers.svelte`; `leak-test.ps1 -Watch`.
    - Ruling: after an edit of the bundle in use, the service reconnects to the same server
      when it is still there, and rotates only if that fails or the server was removed.
    - Ruling: an edit is not counted against the 20-bundle cap; the edited bundle takes the
      old one's place.
    - Ruling: an added file's id must also be free as a file name, whatever the case; a name
      that gives no usable id (or a Windows device name) becomes `server` or `server-<name>`.
    - Ruling: removing servers does not prune an explicit `protocols` list; if no remaining
      server uses a listed protocol, the import refuses the edit.
    - Ruling: dropped files that are all `.conf`/`.ovpn` are servers for the bundle in use;
      any other single file is tried as a bundle.
    - Checked in `th-test` under `leak-test.ps1 -Watch`, tunnel up throughout. First
      capture (100 s), through `ctl`: add `ovpn.ovpn` (stayed on the same server), connect
      to it, remove it while in use (moved to WireGuard). Second capture (75 s), through the
      window by keyboard: connect to an added server and remove it while in use. Both: 0
      frames sent by the VM outside the tunnel, 0 samples with the kill-switch off.
    - Also through the window, not inside a capture I can vouch for: adding
      `ovpn-auth.ovpn` with an edited name while connected (the tunnel stayed on its server)
      and signing in when prompted.
    - Not checked by me: dropping config files on the window (needs a mouse), and a hostile
      file through the window (covered by th-core and orchestrator tests).
    - IPC: `AddProfiles { bundle_id, files: [{ name, file_name, content_base64 }] }` and
      `RemoveProfiles { bundle_id, profile_ids }`, both answered like an import (`Imported` or
      `ImportFailed` with every error).
    - Service: rebuild the zip deterministically from the installed manifest and configs plus
      the change, import it through the normal path, move the credentials to the new id, delete
      the old bundle. If it was active and connected, rotate into the new one with the
      kill-switch held (no unblocked window).
    - th-core: deriving a profile id from a file name (`^[a-z0-9-]{1,40}$`, unique with `-2`,
      `-3`, …), and the deterministic rebuild, tested on any platform.
    - UI: Add server (picker or drop, editable names), Remove on each profile (confirmation).
    - Test: th-core tests for the id derivation and the rebuild (same edit, same id; a hostile
      added file refused with its line); orchestrator tests for credentials carried over and
      the active swap; in the VM, add the lab's `ovpn-auth.ovpn` to `bundle-wg.zip` through
      the UI, connect to it, then remove it, with the leak capture running throughout.
19. [x] NSIS installer hooks (service install and uninstall, full cleanup) and
    `docs/TESTING.md` covering every acceptance criterion.
    - Landed: `app/src-tauri/windows/hooks.nsh`; `tauri.conf.json` (per-machine install,
      `th-service.exe` as a resource in `tauri.installer.conf.json`, used by `npm run installer`,
      so that the app still compiles before the service has been built); `svc::install` safe
      over an existing registration, `svc::uninstall` cleaning up whatever state it finds;
      `PROTOCOL_VERSION` 2; `docs/TESTING.md`; `leak-test.ps1 -Service`;
      `bundle-authfile.zip` in the lab.
    - Decided: the protocol version is raised whenever a request, response or event is
      added or changed, starting with 2; the installer also replaces app and service
      together.
    - Ruling: the hooks close the app before touching the service (Tauri's own check comes
      later and can be cancelled or fail, leaving the service removed with the app open).
    - Ruling: an upgrade drops the tunnel and lifts the block until the user connects again.
    - Checked in `th-test` from the `clean` checkpoint, results in `docs/TESTING.md`:
      install, upgrade, three uninstalls (service running, service just killed, app open),
      and the acceptance criteria against the installed build, including the 20-rotation
      leak test (0 frames outside the tunnel).
    - **Open: the final pass on the PC.** A person's job, not a script's (the kill-switch
      rule keeps it off the PC for automation); TESTING.md §3 has the steps and the recovery
      command.
    - Two acceptance criteria stay unticked: "the same public IP" and "runtime too old" pass
      in tests but were not reproduced live (the lab gives every server its own address, and
      has no old runtime).
    - Not checked: the installer's interactive pages (every run was `/S`), launching the app
      from the Start menu, and an upgrade from an older version number.
    - Noticed, not changed: the app's file is `th-app.exe` (Task Manager shows that name);
      `mainBinaryName` would make it `TunnelHop.exe`. And a reinstall after an uninstall does
      not switch autostart on again, since the "already offered" marker stays in the user's
      profile.
    - Decide here: requests were added in steps 27 and 28 with `PROTOCOL_VERSION` still 1.
      Either bump it whenever requests are added, or have the installer guarantee that the
      app and the service are always replaced together.
    - Create: `app/src-tauri/windows/hooks.nsh`, `docs/TESTING.md`
    - Modify: `app/src-tauri/tauri.conf.json` (`bundle.windows.nsis.installerHooks`,
      `th-service.exe` as a resource)
    - Test: in the VM from the clean checkpoint: install, connect, rotate, uninstall.
      `sc query TunnelHop` should show the service gone, `netsh wfp show filters` should show
      no provider GUID, and internet should work. Then one final pass on the host PC itself.

### Postponed nits
20. [ ] `crates/th-core/src/ipc.rs` (`FrameBuffer::next_frame`): remember how far the buffer
    has been scanned, so a 27 MB import isn't rescanned on every push.
21. [ ] `crates/th-core/src/ipc.rs` (`Request::validate`): validate the import payload without
    decoding 20 MB just to discard it, or hand the decoded bytes back to the caller.
22. [ ] `crates/th-core/src/rotation.rs` (`Rotator::settle`): don't ignore the steady-state
    `engage` result; log it or surface it in `Status`.
23. [x] `.github/workflows/ci.yml`: pin actions by commit SHA and add
    `permissions: contents: read`.
    - Landed: both workflows, `release-gate.yml` too, before the repository goes public
      (audit 2026-10-11). The pins keep the versions in use: `actions/checkout` v4.4.0 and
      `Swatinem/rust-cache` v2.9.2.

### Added after checking real ProtonVPN files
24. [x] OpenVPN credentials when the config has none (core part). The service, management and
    UI parts are folded into steps 10, 15 and 18.
25. [x] Rotations must change the public IP (engine). The service part is folded into step 14.
26. [x] `Secret` wipes its memory on drop — `zeroize` on `ipc::Secret` and
    `sanitize::Credentials`, and on the `auth.txt` text while it's parsed (step 10's branch).

### Added after the first run on the PC
29. [x] A bundle from loose config files. With no bundle in use, picking or dropping
    `.conf`/`.ovpn` files is refused today ("Servers are added to the bundle in use"), so a
    user whose provider hands out single files, not a zip, cannot start at all.
    - With no bundle in use, the chosen files become a new bundle, which is then the one in
      use. With a bundle in use nothing changes: the files are added to it (step 28).
    - A zip with no `manifest.json` that holds only `.conf`/`.ovpn` files (what a user gets
      by zipping those files by hand) is treated as the same loose files, at any folder depth,
      instead of being refused entry by entry. Anything else in such a zip still refuses it.
    - Core: `edit::create(name, files)` builds the manifest and the zip from nothing, with the
      same file checks, ids and deterministic zip as `edit::rebuild`. The ordinary import then
      judges the configs, so a hostile file is refused exactly as in a provider's zip.
    - IPC: a `CreateBundle { name, files }` request answered with `Imported`/`ImportFailed`;
      `PROTOCOL_VERSION` 3. Service: create, import, select; the cap of 20 applies.
      `ctl create <name> <files…>`.
    - UI: the same naming dialog as for adding servers, plus a field for the bundle's name
      (default "My servers"); the empty state says that config files work too and gets an
      "Add servers…" button next to "Import bundle…". SPEC §3.5 says the same.
    - Proven by: core tests (one file, several, both protocols, a hostile file, an unknown
      extension, a duplicate name, too large); orchestrator tests (created and selected, cap
      reached, refused with nothing left behind); in `th-test`, `ctl create` with the lab's
      WireGuard and OpenVPN files then connect and rotate, and the same through the window.
    - Landed: `edit::create`, `edit::from_config_zip` (`crates/th-core/src/edit.rs`);
      `bundle::read_entries` takes the name rule; `Request::CreateBundle`,
      `PROTOCOL_VERSION` 3; `Orchestrator::create` and one shared `install` path for an
      import, a zip of configs and a new bundle; `ctl create`; the app's `create_bundle`;
      `AddServers.svelte` with a bundle-name field; the empty state and its "Add servers…"
      button; SPEC §3.5 and §5.
    - Ruling: a zip counts as bare configs when it has no `manifest.json` and at least one
      `.conf`/`.ovpn`; any other file in it refuses the whole zip, naming the file.
    - Ruling: a bundle made from a zip is called "My servers": an import carries no name.
    - Ruling: the service makes the new bundle active only when no bundle is; with one in
      use (reachable through `ctl create` only) it is installed beside it and the tunnel is
      not touched.
    - Ruling: the empty state now leads with config files; a prepared TunnelHop bundle is
      mentioned last, since no provider ships one.
    - Checked in `th-test` (2026-10-10, installed build): `ctl create` with `wg-a.conf`,
      `wg-b.conf` and `ovpn.ovpn` gave a bundle in use, three rotations across all three
      servers with the kill-switch on; a file with `PostUp` was refused with its line and no
      `calc` ran; a zip made by `Compress-Archive` imported as "My servers" without touching
      the tunnel. Through the window by keyboard: "Add servers…", two files in the picker,
      the dialog with the bundle name, Create, then Connect reached `connected`.
    - Not checked: dropping files or a zip on the window (it needs a mouse); a zip made by
      Explorer's "Compress to ZIP" (the lab one came from `Compress-Archive`); real provider
      files.
    - Open: whether a second bundle can be made from files while one is in use (today's
      answer in the window: no, they are added to it).
30. [x] A runtime installed after the service started is noticed. On the PC, WireGuard was
    installed a minute after the service started and stayed "not installed" until a restart.
    - Landed: `Parts::discover` and `Orchestrator::look_for_runtimes`
      (`crates/th-service/src/orchestrator.rs`); `runtimes::discover_one`; `svc::driver_for`;
      `Rotator::add_driver`.
    - Ruling: the look runs on the one-second tick, every 10 s, only for runtimes that are
      missing or too old; nothing runs once both are usable.
    - Ruling: only "not usable → usable" is followed. A runtime removed while the service
      runs is still reported as available and fails at connect.
    - Checked in `th-test` (2026-10-10): the service started with WireGuard's folder moved
      aside (`missing`, connect refused); 8 s after the folder was back the status said
      `available`, and connect and rotate worked.
31. [x] "Unavailable" explains itself, and the dismiss cross is centred. On the PC, OpenVPN
    Connect was installed and the row only said "OpenVPN is not installed".
    - Landed: `app/src/lib/RuntimeHelp.svelte` (new); the badge in `Servers.svelte` is a
      button with a "Why?" link; `runtimeName` in `ipc.ts` ("OpenVPN Community"); the dismiss
      buttons and bar padding in `+page.svelte`; SPEC §5.
    - Ruling: the dialog shows the download address with a "Copy link" button and opens no
      browser. Opening links needs a Tauri plugin the app does not have, and a new dependency
      is the user's call.
    - Ruling: the dialog closes by itself once the runtime is found (step 30).
    - Ruling: the cross is drawn as an icon. The cause of the misalignment was Fluent's
      multi-line message bar pinning the dismiss button's content to its top edge, and
      keeping an empty row for action buttons under the text.
    - Checked in `th-test` (2026-10-10) by keyboard, with OpenVPN's folder moved aside: the
      row, the dialog, "Copy link" → "Copied", the dialog closing and the server becoming
      connectable about 10 s after the folder was back; a notice bar with the cross centred
      on its line.
    - Not checked: the "too old" wording of the dialog, the WireGuard variant, dark theme,
      and a mouse click on the badge (the VM is driven by keyboard).
32. [x] The app in ten languages, chosen from Windows' display language: English, Ukrainian,
    Spanish, French, German, Portuguese, Italian, Polish, Simplified Chinese, Japanese.
    - Landed: `app/locales/<tag>.json` (one file per language, read by the window and the
      tray); `app/src-tauri/src/lang.rs` (the choice, from `GetUserPreferredUILanguages`, and
      the Rust side's text); `app/src/lib/i18n.ts`; every text of the window, its dialogs,
      the tray, the pickers and the messages about a chosen file; SPEC §5; TESTING §2.
    - Not translated, by decision: what the service says (errors, import error lines,
      alerts), `th-service`'s command line, the logs. Nothing under `crates/` changed and
      the protocol is still version 3.
    - Ruling: no translation library; `i18n.ts` has `t`, `tn` (the form for a number) and
      `sentences`. No language picker: `TUNNELHOP_LANG` overrides Windows, for testing.
    - Ruling: interval labels are "15 min", "1 h", "2 h" in English too (were "1 hour",
      "2 hours"), so the tray needs no plural rules.
    - Ruling: Traditional Chinese reads English; every Portuguese region reads the Brazilian
      text; texts carry no markup, so `.conf`, `.ovpn` and `.zip` lost their code styling in
      two places.
    - A test holds the files together: every language has every text, the same
      placeholders, and the plural forms its numbers ask for.
    - Checked in `th-test` (2026-10-10), installer built from the branch, window 480 px wide,
      `TUNNELHOP_LANG` set to `uk`, `de` and `ja` in turn: the whole window in each, plural
      forms ("3 сервери", "サーバー 3 台"), the interval from the Rust side ("1 時間"), the
      delete confirmation in Ukrainian, nothing cut off. With no override the VM's Windows
      (Russian, then English) gave English.
    - Not checked: the tray menu and notifications on screen (the VM's keyboard could not
      open the tray; their text has unit tests), the other six languages on screen, a
      Windows whose display language is one of the nine, dark theme. The translations were
      written without a native speaker's review.
33. [x] The installer in the same ten languages, taken from Windows as the app's is.
    - Landed: `languages` in `tauri.installer.conf.json` (no selector);
      `app/src-tauri/windows/messages.nsh` (TunnelHop's four progress lines and two
      warnings, per language); `windows/Polish.nsh` (Tauri ships its own pages for nine of
      the ten, not for Polish); `hooks.nsh` uses them; SPEC §5; TESTING §3.
    - Ruling: the hook texts are chosen at run time by `$LANGUAGE`, not as `LangString`s.
      Tauri reads `hooks.nsh` before it loads the languages, where a `LangString` cannot
      name one.
    - Ruling: the command under each warning is not translated; it is typed as it stands.
    - Checked in `th-test` (2026-10-11): silent install, install over it and uninstall, each
      exit 0, service running and then nothing left. Then with the Ukrainian language pack
      and Ukrainian as the display language: the installer's welcome, folder, progress and
      finish pages in Ukrainian, and the app it started in Ukrainian with no
      `TUNNELHOP_LANG` set, which also shows step 32's choice working from Windows itself.
    - Not checked: TunnelHop's own lines and warnings on screen in any language but English
      (they show in the details list and on a failure; the keyboard could not open either),
      the uninstaller on screen, and the other eight languages.
34. [x] A server that refuses the saved sign-in is asked about, not retried. On the PC,
    Proton's OpenVPN server answered AUTH_FAILED: it was tried three times with traffic
    blocked, and the saved sign-in could not be changed (re-adding the server reuses the
    bundle's).
    - Landed: `DriverError::CredentialsRefused`; the engine remembers such a profile
      (`refused_credentials`), tries it once, leaves it out of rotation and refuses a
      connect by name until `SetCredentials`; the status reports it as having no
      credentials. The window opens the sign-in dialog by itself, offers the new sign-in
      for every OpenVPN server of the bundle, drops spaces around a pasted value, and shows
      a failed connect once.
    - Ruling: remembered in memory only; after a service restart the server is tried once
      more. No protocol change: a refused sign-in reads as `has_credentials: false`.
    - Checked in `th-test` (2026-10-11) against the lab's OpenVPN server, which checks the
      sign-in: a wrong password gave one attempt, one error bar and the dialog with the
      refusal; the right one, typed with a trailing space and "every server" on, connected
      both OpenVPN servers of the bundle.
    - Not done: changing a sign-in that the server accepts (there is still no button for
      it), and the same handling when a tunnel that was up loses its sign-in mid-session.
35. [x] Russian, as an eleventh language for the app and the installer. On the PC, whose
    Windows is in Russian, the app showed English.
    - Landed: `app/locales/ru.json`; Russian in `lang.rs`, `i18n.ts`, the installer's
      `languages` and `messages.nsh`; SPEC §5 and TESTING §3 say eleven.
    - The sign-in dialog now always says it wants the provider's OpenVPN pair, not the
      account's sign-in (landed with step 34's branch).
    - Checked in `th-test` (2026-10-11), Windows in Russian, no `TUNNELHOP_LANG`: the window
      and the sign-in dialog in Russian, plural forms right ("3 сервера").
    - Not checked: the installer's own pages in Russian on screen, the tray. Written without
      a native speaker's review.
37. [x] Export a bundle, optionally password-protected, and import a protected one. Asked for:
    an export of the imported profiles in the bundle format, as a zip; then the sign-ins in
    the manifest, and a password-protected zip rather than 7z.
    (36 is the single-server rotation step, on its own branch.)
    - Landed: an optional manifest `credentials` block (SPEC §3.2), moved into DPAPI by the
      import and never kept in the installed manifest; AES-encrypted entries read with a
      password, ZipCrypto refused (§3.1, §3.3); `ExportBundle` / `Exported` and
      `PasswordNeeded` (protocol 5); Export per bundle row and a password prompt on import
      (§3.6, §5); `docs/manifest.schema.json`.
    - Rulings: AES zip, not 7z — the import runs as SYSTEM on untrusted input, and a 7z
      parser is a far larger surface for the same Explorer limitation. Sign-ins in the
      manifest, not `auth.txt` — it holds one pair for a whole bundle, the store holds a
      default and per-server ones. `schema_version` stays "1": the block is optional. The
      password is offered and recommended, not required (as asked); an unprotected export says
      so on its button. Sign-ins on by default, written per server only where they differ from
      the default.
    - Checked in `th-test` (2026-10-11), Windows in Russian: the dialog, the mismatch line and
      the save dialog; the file written as the user (C:\th refused it, as it should), every
      entry AES (method 99) with no key or username readable; the bundle deleted and the file
      imported through the window: wrong password refused, right one imported without asking
      for a sign-in, and the lab OpenVPN server connected with the sign-in from the file.
      Found there and fixed: the "exported" notice never showed.
    - Not checked: 7-Zip opening the file; an unprotected export on screen (covered by tests).
      Translations written without a native speaker's review.

36. [x] Rotation is inactive with one usable server. On the PC, a bundle of one server was
    dropped and reconnected to the same server every interval, with traffic blocked
    meanwhile.
    - Landed: `Rotator::can_rotate` (more than one usable profile), required by `due()`;
      `RotateNow` refused without it; `StatusReport.rotatable`, so `PROTOCOL_VERSION` 4; the
      tray and the window grey Rotate Now, auto-rotation and the interval out, keep the stored
      settings, and say why; blocked with one server, the window's button is Connect.
    - Ruling: the refusal is in `RotateNow`, not the engine: Connect without a profile, a lost
      tunnel and the edit path go through `rotate()` and must keep working with one server.
    - Checked in `th-test` (2026-10-11) with the interval at 1 minute: one server, connected
      at 13:26:23, still the same tunnel at 13:29 and `ctl rotate` refused; the window greyed
      with its explanation. A second server added: controls enabled, and the timer rotated
      to it.
    - Note: adding a second server after the interval has passed rotates within the next
      tick, since the interval counts from the connect.
    - Not checked: the tray on screen.
38. [x] The missing tests, from the follow-up files of earlier steps.
    - Landed: service tests for a delete whose sign-in or files cannot be removed, an edit
      while blocked with no tunnel, onto a bundle already installed, and one whose sign-in
      cannot be carried over, and a runtime found missing, then too old, then usable;
      `actions.rs` in the app for what the window and the tray send and the stale-status
      guard; vitest (`npm test`, in the pre-push hook) for the import's switch-or-offer
      decision, the texts and `runtimeProblem`; live tests `svc_live` (install, crash,
      uninstall) and the OpenVPN connect timeout; the management password file removed by a
      drop guard.
    - Rulings: vitest pinned to 5.0.2, the newest older than two weeks; no end-to-end test
      for a squatted management port or for `create` failing to make a bundle active (each
      needs a hook into the service, see TESTING.md §6).
    - Checked in `th-test` (2026-10-11): `svc_live`, `ovpn_live` (4 tests, 73 s) and
      `ovpn_mgmt_live` pass. `svc_live` found that `sc.exe` answers in the display language;
      it reads the service manager instead.

### Public release
39. [x] Release builds from CI: a `v<version>` tag builds the installer on `windows-latest`
    and attaches it, with `SHA256SUMS.txt`, to a draft GitHub Release (`release.yml`).
    - Landed: the tag must match the version in `Cargo.toml`, `tauri.conf.json` and
      `package.json`; the workspace tests run on the tagged commit; the shipped
      `th-service.exe` is checked for the dev safety timer; only the small job that creates
      the draft may write. DEVELOPMENT.md, "Cutting a release", has the procedure.
    - Rulings: drafts only, published by a person (the installer is unsigned); Node 24
      through `actions/setup-node`, the version the app is developed and tested with, not
      whatever the runner ships. Code signing is not planned.
40. [x] Third-party notices ship with the installer: `THIRD-PARTY-NOTICES.txt` (every crate in
    the two exes and every npm package in the window, each with its licence text) and
    `THIRD-PARTY-NOTICES-RUST.html` (the standard library's), installed beside the exes.
    - Landed: `scripts/third-party-notices.mjs`, with `cargo about` configured in
      `about.toml`; both files are committed, and `release.yml` refuses a release when
      `--check` finds them stale. Checked in `th-test`: installed and uninstalled with the app.
    - Rulings: MPL-2.0 and Unicode-3.0 crates ship with their notices, MPL-2.0 ones with where
      their source is (decided with the developer); the std notices are the toolchain's own
      HTML, copied rather than converted; three npm packages without a licence file get the
      copyright line of their upstream LICENSE, any other such package stops generation.
41. [x] The window opens tall enough for its view, and has an About popup.
    - Landed: 600×780 (was 680), capped to the monitor's work area before the first show
      (`window::fitted_height`); a (?) in the status card opens About with the version, the
      licence, the notices' location and three GitHub addresses to copy; nine keys in all 11
      locales.
    - Rulings: addresses copied, not opened (SPEC §5 unchanged in that; no opener plugin); the
      (?) in the status card's corner; the README screenshot is retaken at the new size.
    - Checked in `th-test` at 1920×1080: en, uk and ru with no scrollbar; the popup by keyboard,
      Copy and Esc; at 1366×768 the window capped and fully on screen.
42. [x] Only administrators can write to the install folder, whichever one was chosen (SPEC
    §6). The installer's folder page let an administrator install into, say, `C:\TunnelHop`,
    where every signed-in user has Modify, and so could replace `th-service.exe`, which runs as
    LocalSystem (the installer follow-up of step 19, confirmed: the folder page is there).
    - Landed: `TH_LOCK_INSTDIR` in `hooks.nsh`, run at the end of the pre-install hook, after
      Tauri has created the folder and before any file is copied. `icacls` makes Administrators
      the owner, resets everything below to inherited, then replaces the folder's permissions
      with SYSTEM and Administrators full control, Users and app packages read and execute.
      Any failure stops the install with a message in all 11 languages.
    - Rulings: the folder page stays, and the folder is locked instead. Tauri has no switch for
      the page, and a template of our own would have to follow every Tauri upgrade. Well-known
      SIDs, because group names are translated. TrustedInstaller loses its entry under Program
      Files; Windows doesn't service this folder.
    - Checked in `th-test`. Into `C:\TunnelHop` from `clean`: a standard user was denied both
      creating a file and replacing `th-service.exe`, which were allowed in a folder made the
      ordinary way beside it. The upgrade into the same folder and the uninstall were clean.
      The v0.9.0 release in Program Files, upgraded: the permissions were replaced, the
      service was running, and `ctl status` answered. Not checked: the failure message, as
      no folder in the lab makes `icacls` fail.
43. [x] The uninstaller never reports success with the service left behind (SPEC §6). Found while
    testing 0.9.2: Smart App Control blocked `nsExec.dll`, the unsigned NSIS plugin that ran
    every command in `hooks.nsh`. The app was removed, and the service stayed.
    - Landed: `TH_RUN` in `hooks.nsh` runs the commands with NSIS's own `ExecWait`, and gives -1
      when one could not be started. A failed removal now stops the uninstall before any file
      is deleted.
    - Rulings: a console window shows while a command runs, and the commands' output is no
      longer in the installer's log; that is the price of needing no plugin. When
      `th-service.exe` is missing the uninstall goes on, or it could never finish. The warning's
      text is unchanged, as it still holds.
    - Checked in `th-test` (TESTING §3). Still open: other unsigned files can be blocked until
      the builds are signed.
44. [x] The lab in one command: `scripts\dev.ps1` with `status`, `start`, `stop` and `purge`
    (DEVELOPMENT.md §5), so that a break from the work gives the PC its memory and disk back
    without the lab having to be built again.
    - Landed: `stop` saves the VM, stops the servers and quits Docker Desktop. `start` creates
      what is missing (the network, the servers' keys, the VM from its export) and starts the
      rest. `purge` removes the VM with its checkpoints, the containers and images, the
      network and `target\`, keeping an export of the `clean` checkpoint; `-All` removes that
      too. The network's two moments ask for an administrator in a window of their own. A
      `justfile` gives the four the short names `just status`, `start`, `stop` and `purge`.
    - Rulings: the VM comes back from an export, not from an unattended Windows install
      (decided with the developer): 22 seconds and 18.6 GB, but this PC only, because of the
      VM's TPM key. The export is written beside the old one and swapped in once complete, and
      the VM is removed only after that. `purge` keeps the export unless `-All`, since without
      it `start` has nothing to import. Docker Desktop is left running when it has other
      containers. The tools of §1 stay installed.
    - Checked on the PC: `status`, `stop`, `start` (th-test reached the probe afterwards), the
      export, and `purge` declined at its question. The export imported as a second VM and
      came up as `clean` (WireGuard, OpenVPN, no TunnelHop).

## How to check it
- `cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`
  (on the PC, and on CI for every PR)
- `cd app && npm run check && npm test` (the window's types and its own logic)
- Live tests, in the test VM only: `cargo test -p th-service -- --ignored`, run through
  PowerShell Direct as described in DEVELOPMENT.md
- The leak procedure in DEVELOPMENT.md: an empty capture apart from VPN endpoints, DHCP and NDP

## Do not touch
- **The user's own WireGuard and OpenVPN tunnels.** Only `th-`-prefixed tunnel services and our
  own `openvpn.exe` job are ever managed. Never set
  `HKLM\Software\WireGuard\DangerousScriptExecution`.
- **No `requireAdministrator` manifest on the UI.** All privilege lives in `th-service.exe`.
- **Never reimplement tunnel crypto or drivers.** Delegating to the installed runtimes is the
  premise.
- **No code copied from wireguard-windows, OpenVPN or other VPN clients.** Describe behaviour,
  write it fresh.
- **Never commit real VPN configs or credentials.** `.gitignore` refuses `*.conf`, `*.ovpn`,
  `auth.txt` and `*.zip` outside test fixtures; fixtures stay obviously fake.
- **Never run the kill-switch or live tests on the host PC** before step 19's final pass.

## Decisions so far

Made with the developer:
- **Architecture:** privileged service plus an unelevated Tauri v2 UI. Bundles are hostile by
  default. An app-owned WFP kill-switch across rotation.
- **Runtimes:** WireGuard ≥ 0.5.3, OpenVPN ≥ 2.6.
- **Allowlist additions:** `reneg-sec <n>` and `setenv CLIENT_CERT 0` (ProtonVPN ships both).
- **Missing OpenVPN credentials:** asked for once in the UI and stored via DPAPI. An `auth.txt`
  in the bundle stays supported.
- **Rotations must visibly change the public IP.** A same-IP result is a soft failure, never a
  reason to block.
- **Testing:** the Windows phase runs on an x64 Windows PC, with live tests in a Hyper-V VM
  controlled through PowerShell Direct (DEVELOPMENT.md).

Assumed and open to change:
- Svelte 5 for the UI.
- LAN blocked while the kill-switch is engaged.
- "Ping" dropped from the dashboard.
- Probe endpoints: ipify, then ipinfo `/ip`.

Implementation rulings worth knowing (full text in the commit bodies):
- **Import** returns `ImportedBundle` with the manifest, endpoints, credentials and
  `needs_credentials`. Only referenced files are written.
- **OpenVPN tokenizer:** it mirrors OpenVPN's own quoting, escaping and comment rules. Lines
  over 255 bytes and NUL bytes are refused, inside inline blocks too, because OpenVPN reads in
  256-byte chunks.
- **Certificates and keys** must be inline in the `.ovpn`, not referenced as separate files.
- **Engine safety:** a kill-switch engage failure aborts before teardown, and a teardown
  failure stops in `Blocked` rather than raising a second tunnel. `stay_down` keeps the
  kill-switch engaged.
- **Credentials over IPC** are refused if they contain CR, LF or NUL or exceed 256 characters.
  Profile ids follow the manifest's `^[a-z0-9-]{1,40}$`.
- **Protocol version** stays 1 until something speaking it ships.
- **Store ACLs (step 10):** the root and `secrets\` are created with their DACL already set,
  so they're never briefly open to what `ProgramData` grants. Each start re-applies the DACLs.
  A pre-existing root that is a link, or is owned by anyone but SYSTEM, Administrators or the
  service, is treated as planted: it's deleted and created again. Owners aren't changed.
- **Credential files (step 10):** `secrets\credentials\<bundle_id>\bundle.cred` holds the
  bundle-wide default (`SetCredentials` with no profiles); `profile.<id>.cred` holds one
  profile's credentials and wins over the default. Each is DPAPI under the service's account
  with fixed extra entropy, and never `CRYPTPROTECT_LOCAL_MACHINE`. Ids are re-validated
  before they become file names.
- **Runtimes (step 10):** an executable whose version can't be read counts as "too old"
  (found `unknown`), which disables its protocol. `th-service runtimes` prints what was found.
- **`settings.json`:** unknown fields are ignored, and invalid values are dropped one by one.
- **`disengage`** is a no-op until step 13 gives it a kill-switch to remove.
- **`install` registers the executable where it is.** It must sit in a directory only
  administrators can write (Program Files; `C:\th` in the VM is locked down for this).
- **Pipe rights (step 11):** for a pipe, `GW` includes `FILE_CREATE_PIPE_INSTANCE` (the
  `FILE_APPEND_DATA` bit), so the plan's `GRGW` would let any logged-in user add an instance
  of `\\.\pipe\tunnelhop` and impersonate the service to the UI. Interactive users get
  `0x12019b` instead. Clients must therefore open the pipe with an explicit mask (read,
  write-data, write-attributes) rather than `GENERIC_WRITE`: `pipe::connect` does that, with
  `SECURITY_IDENTIFICATION` so a server can never act as its client. The owner (`OW`, the
  creating process) keeps full control so the service can add instances.
- **Pipe protocol (step 11):** `Hello` within 10 s or the connection is dropped; a request
  before `Hello`, a wrong version, a second `Hello`, an oversized or unparsable line all close
  or refuse as tested. `Ping` is answered by the pipe itself. The first instance uses
  `FILE_FLAG_FIRST_PIPE_INSTANCE`, so the service refuses to start if the name is taken.
  Remote clients are rejected.
- **Pipe limits (step 11 review):** at most 4 KB before `Hello`; 16 clients in all and 4 per
  Windows logon session; a client whose message takes over 30 s to write (it stopped reading)
  is dropped. There is no idle timeout: the UI waits for events for hours. All are fields of
  `pipe::Limits`, so tests can shorten them.
- **Clients verify the server (step 11 review):** `pipe::connect` refuses a pipe whose owner is
  not SYSTEM or Administrators. While the service is stopped any user could create the name,
  and the UI would otherwise send that impostor its credentials.
- **A failed pipe stops the service** with service-specific code 2, and `install` enables the
  restart actions for non-crash failures, so the SCM restarts it rather than reporting RUNNING.
- **Our tunnels (step 12):** `tunnel_name::is_ours` accepts exactly the generated shape, `th-`
  and 12 lowercase hex characters. The prefix alone would have claimed a user's `th-home`.
- **WireGuard endpoints (step 12):** the copy in `tunnels\` has each peer's `Endpoint`
  rewritten to the resolved address, peers in file order. A count mismatch is an error.
  `reconcile` reads the endpoints back from that copy and leaves `profile_id` empty; the
  orchestrator maps the tunnel name back to a profile.
- **Test servers in Docker Desktop, not a VM (step 12):** they run as containers on the PC,
  published only on addresses the PC holds on `th-lab`: the VPN servers on 192.168.77.1, the
  probe on 198.18.77.2. That saves a VM's RAM and an OS install; the kill-switch and every live
  test still run only in `th-test`. WireGuard is published on 41820/41821, because Windows
  reserves blocks of the dynamic port range (here 51786–51885) for Hyper-V and WinNAT.
- **One probe endpoint in the lab (step 12):** instead of one "what's my IP" per tunnel,
  `http://198.18.77.2:8080/` answers with the caller's address. Each server NATs its tunnel
  out through its own address and sends probe requests from its tunnel straight to the
  endpoint, so that one URL tells "no tunnel" (`172.31.77.1`, Docker's proxy) from each tunnel
  (`.11`, `.12`, `.13`), as a public service would. It is off the lab subnet so it is always
  routed through the tunnel: OpenVPN's `redirect-gateway` exempts the server's address, and
  an on-link address bypasses the tunnel and is blocked by WireGuard's own kill-switch.
- **Leak filter:** allows only the VPN ports on 192.168.77.1, which is also the VM's gateway.
- **Static C runtime (`.cargo/config.toml`):** Windows binaries link the CRT statically, so
  `th-service.exe` runs where the Visual C++ Redistributable is absent (a fresh Windows).
- **`secrets\` and uninstall:** Administrators may list and delete there but not read
  (`0x110081` on folders, `0x110080` on files), so an uninstall running as an administrator
  removes the store. The blobs stay DPAPI-sealed for SYSTEM regardless.
- **Tests that need SYSTEM** run through `scripts\vm.ps1 test <target> -AsSystem`.
- **The test VM is Windows 11 Home**, which most users run. PowerShell Direct and everything
  the tests need work on it.
- **Kill-switch filters (step 13):** a fixed provider and sublayer, the sublayer at the
  highest weight. Permits (weight 15): loopback, DHCPv4 and DHCPv6, ICMPv6 types 133–137, and
  each endpoint by address, port and protocol. Blocks (weight 0) on all four ALE layers carry
  `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT`, so no other sublayer's permit overrides them.
  Interface permits are named per LUID and survive a re-engage. Every change is one
  transaction; `disengage` also removes the sublayer and provider.
- **Kill-switch and WireGuard's own (step 13, settled):** when a WireGuard config routes
  everything, WireGuard's own kill-switch is active too, and traffic flows only when both
  sublayers permit it: ours through the interface permit, WireGuard's through its tunnel. Our
  block is final and WireGuard's stays in force independently; neither weakens the other.
- **Dev safety timer (step 13):** the `dev-safety` feature lifts an engage not confirmed within
  120 s (`TH_DEV_SAFETY_SECONDS` in tests). Allowing a tunnel interface counts as confirmation.
  A dev build logs the marker on every command, which keeps the marker in the binary; CI fails
  if a release build contains it, or if a dev-safety build does not.
- **Live kill-switch tests refuse to run unless `TH_TEST_VM=1`**, which only `scripts\vm.ps1`
  sets, a second guard beside `#[ignore]` against running one on the PC.
- **Orchestrator (step 14):** importing a bundle does not activate it; `SelectBundle` does, and
  first disconnects and lifts the block of the bundle before. At start the service reopens the
  active bundle, adopts that bundle's leftover tunnel, removes any other `th-` tunnel, and keeps
  a block it finds (`Blocked`; Disconnect lifts it even with no bundle). STOP and PRESHUTDOWN
  disconnect and lift the block, bounded to 20 s. `probe_urls` is read at start.
- **The probe** follows no redirects, ignores system proxy settings, and treats an answer over
  64 bytes as no address.
- **Endpoint resolution:** one address per endpoint, IPv4 first, in config order.
- **What the leak test counts:** frames the VM *sends* on its physical adapter. pktmon captures
  before the firewall, so inbound packets appear whether or not they are let in; they are listed
  for information only.
- **Management client (step 15):** notifications that arrive while a command waits for its
  answer are queued, never dropped or mistaken for the answer. A port that does not ask for the
  management password is refused as not ours. An error from a command names only the command's
  first word, since the rest can be a credential. Credentials are double-quoted with `\` and `"`
  escaped; line breaks are already refused at the IPC layer.
- **OpenVPN driver (step 16):**
  - OpenVPN tunnels are never adopted after a restart: the job kills `openvpn.exe` with the
    service, so none can still be up. `reconcile` only clears what a killed one left: the
    host route to its server, any manually added routes on its adapter, and its files.
  - Routes on the adapter are cleared only while the adapter is down. One that is up again
    carries another OpenVPN, perhaps the user's own.
  - `--log <logs>\openvpn-<tunnel>.log` is added to SPEC §4.3's command line, so a failure
    can be read in OpenVPN's own words.
  - Only the `Auth` realm is answered; a private-key passphrase prompt fails the connect.

- **Managing and editing bundles (asked 2026-10-07, after step 17's first look):**
  - Editing a bundle's servers produces a new bundle through the normal import, rather than
    a separate editable list. That keeps one validation path and immutable bundle ids, and the
    UI never reads files holding private keys.
  - Servers are added from `.conf`/`.ovpn` files (picker or drop), not pasted text.
  - Ruling: at most 20 bundles are installed at once (SPEC §3.5). Cost if wrong: a user with
    more deletes one first.
  - The steps are numbered 27 and 28 because 20–26 are taken; they run before step 19, the
    installer.
  - The pop-up seen at sign-in in the VM is OpenVPN GUI, which ships with OpenVPN and finds no
    configs of its own. It isn't TunnelHop's, and TunnelHop leaves it alone.
- **Licence (2026-10-11, before going public):** MIT OR Apache-2.0, at the user's option, with
  the Apache-2.0 contribution clause in the README. The repository's history stays as it is.
- **Third-party licences (2026-10-11):** the MPL-2.0 (`cssparser`, `cssparser-macros`,
  `selectors`, `dtoa-short`, `option-ext`) and Unicode-3.0 crates that Tauri and `dirs` bring
  in ship as they are, with their notices (step 40).

Still open:
1. **A code-signing certificate** for `th-service.exe` and the installer (SmartScreen,
   Defender). Until there is one, builds are unsigned.

## Progress
- **2026-10-06:** steps 1–9 merged (PR #1). The Proton allowlist merged (PR #2). Steps 24–25
  core merged (PRs #3, #4). 103 tests pass on Linux and Windows CI.
- **2026-10-07:** the Windows PC is set up (Rust 1.99, Build Tools, Hyper-V access without
  elevation). Step 10's code and step 26 landed on `feature/service-shell`; 130 tests pass
  on Windows. The `th-test` VM doesn't exist yet, so step 10's VM check is pending.
- **2026-10-07:** step 10 merged (PR #6, VM check still pending). Step 11 merged (PR #7).
- **2026-10-07:** the lab is up: `th-test` (Windows 11 Home, WireGuard 1.1.1, OpenVPN 2.7.7,
  checkpoint `clean`) and the test servers in Docker Desktop. Step 10's VM check and step 12's
  live test pass on `feature/wireguard-driver`; 163 tests pass on the PC.
- **2026-10-07:** step 12 merged (PR #8). Step 13, the kill-switch, landed on
  `feature/killswitch` and passes in `th-test`, `dev-safety` build included.
- **2026-10-07:** step 13 merged (PR #9). Step 14 landed on `feature/orchestrator`: TunnelHop
  rotates end to end in `th-test`, and the WireGuard leak test passes.
- **2026-10-07:** step 14 merged (PR #10). Step 15, the OpenVPN management client, landed on
  `feature/ovpn-management`, checked against transcripts and against the real OpenVPN in
  `th-test`.
- **2026-10-07:** step 15 merged (PR #11). Step 16, the OpenVPN driver, landed on
  `feature/openvpn-driver`: OpenVPN rotates end to end in `th-test`, and the mixed-protocol
  leak test passes. Also fixed: service stop (a step-14 bug).
- **2026-10-07:** step 16 merged (PR #12). Step 17, the app shell, landed on
  `feature/app-shell` and was checked by hand in `th-test`. The default interval became 60
  minutes, and steps 27 and 28 (bundle management, editing servers) were planned.
- **2026-10-10:** step 17 merged (PR #13). Step 18, the server list, bundle import and the
  credentials prompt, landed on `feature/dashboard-import` and was checked in `th-test`.
- **2026-10-10:** step 18 merged (PR #14). Step 27, bundle management, landed on
  `feature/bundle-management` and was checked in `th-test`.
- **2026-10-10:** step 27 merged (PR #15). Step 28, editing a bundle's servers, landed on
  `feature/edit-servers` and was checked in `th-test` under the leak capture.
- **2026-10-10:** step 28 merged (PR #16). Step 19, the installer and `docs/TESTING.md`,
  landed on `feature/installer`; the installer pass and the acceptance criteria were checked
  in `th-test` from the `clean` checkpoint.
- **2026-10-10:** step 19 merged (PR #17). First install on the PC: with no bundle, loose
  `.conf` files could not be added, which became step 29.
- **2026-10-10:** step 29, a bundle from loose config files, landed on
  `feature/bundle-from-files` and was checked in `th-test`.
- **2026-10-10:** step 29 merged (PR #18). Steps 30 and 31 merged (PRs #19, #20), and step
  32, the app in ten languages (PR #21).
- **2026-10-11:** steps 33–35 merged (PRs #22–#24): the installer's languages, the refused
  sign-in, and Russian. Then steps 36 and 37 (PRs #25, #26), two small window fixes (PRs #27,
  #28), and step 38, the missing tests (PR #29). The audit for going public (2026-10-11)
  started: the security round, step 23 included (PR #30), step 39's release workflow (PR #31),
  the user guides and README (PR #32), and the licence (PR #33).
- **2026-10-12:** step 40, the third-party notices, merged (PR #34), and the rest of the audit
  (PRs #35, #36, #39, #41). Step 41, the taller window and About, merged (PR #40), with the
  README screenshot (PRs #38, #42). v0.9.0 was released, and the repository went public.
- **2026-10-12:** step 42, the install folder locked to administrators, landed on
  `fix/install-folder-acl` and was checked in `th-test`.
- **2026-10-12:** step 42 merged (PR #43) and went out as v0.9.1 (PR #44). Step 44, the lab in
  one command, landed on `feature/dev-env-script`; its `purge` and the `start` after it are
  still to be run for real.
- **2026-12-25:** testing the v0.9.2 draft found step 43, the uninstaller that left the service
  behind. It merged (PR #60), the unpublished draft and its tag were replaced, and v0.9.2 was
  released.
- **Next:** the installer and runtime follow-ups: `net stop` failures, runtimes found but
  unusable, late runtimes' leftover tunnels, leftover tunnel services after uninstall, and the
  sign-in after an add. Then the small import ones (macOS leftovers in a zip, long file names,
  the picker's wording). Then the postponed nits (steps 20–22).
