# TunnelHop — Technical Specification

## 1. Summary

TunnelHop is a desktop manager and rotation orchestrator for **WireGuard** and **OpenVPN** on
**Windows 10/11**. It does not implement tunnels itself: it drives the installed native runtimes
(`wireguard.exe`, `openvpn.exe`) and adds what they lack — importing a bundle of profiles,
rotating between them on a schedule, and keeping traffic blocked by its own kill-switch while
it switches.

Configuration arrives as a single `.zip` bundle holding native configs and a manifest. Every
bundle is treated as **untrusted input**.

Supported runtimes: **WireGuard for Windows ≥ 0.5.3**, **OpenVPN ≥ 2.6.0**. Older versions are
reported in the UI and that protocol is disabled.

macOS and Linux are out of scope for v1. The core crate has no platform code, so a later port
replaces the service and drivers, not the logic.

---

## 2. Architecture

### 2.1 Stack

| Part | Choice |
|---|---|
| Core logic | Rust crate `th-core` — manifest, bundle import, config sanitizers, rotation engine, IPC types. Platform-independent. |
| Privileged service | Rust binary `th-service.exe`, a Windows service running as LocalSystem. |
| UI | Tauri v2 + Svelte 5, running **unelevated** as the logged-in user. |
| IPC | Named pipe `\\.\pipe\tunnelhop`, JSON lines, versioned protocol. |
| Installer | Tauri NSIS bundle with hooks that install and remove the service. |

### 2.2 Processes

```
┌────────────────────────────────────────┐
│ tunnelhop.exe  (user, unelevated)      │
│  Tray menu · Dashboard · Bundle import │
└──────────────────┬─────────────────────┘
                   │ \\.\pipe\tunnelhop  (SDDL: SYSTEM, Administrators, Interactive users)
┌──────────────────▼─────────────────────┐
│ th-service.exe  (LocalSystem)          │
│  Bundle store · Rotation engine        │
│  Kill-switch (WFP) · IP probe          │
│  ┌───────────────┐ ┌────────────────┐  │
│  │WireguardDriver│ │ OpenvpnDriver  │  │
│  └──────┬────────┘ └───────┬────────┘  │
└─────────┼──────────────────┼───────────┘
          ▼                  ▼
  WireGuardTunnel$th-…   openvpn.exe (Job Object child,
  (SCM service)          authenticated management socket)
```

- The UI never elevates and never needs to. All privileged work happens in the service.
- The UI sends bundle **bytes** over the pipe (≤ 20 MB). The service never opens a path chosen
  by the user, so a SYSTEM process cannot be tricked into reading a file the user cannot. An
  export (§3.6) goes the other way: the service answers with the zip's bytes, and the UI writes
  them where the user chose.
- The service owns every tunnel. A UI crash changes nothing; a service crash leaves the
  kill-switch in place (fail closed) and the next start reconciles.

### 2.3 Storage

| Path | Contents | Access |
|---|---|---|
| `%ProgramData%\TunnelHop\bundles\<bundle_id>\` | Extracted, sanitized bundle | SYSTEM, Administrators |
| `%ProgramData%\TunnelHop\tunnels\` | WireGuard configs under generated tunnel names | SYSTEM, Administrators |
| `%ProgramData%\TunnelHop\secrets\` | DPAPI blobs (OpenVPN credentials), short-lived management passwords | SYSTEM |
| `%ProgramData%\TunnelHop\settings.json` | Active bundle, selected profile, user overrides | SYSTEM, Administrators |
| `%ProgramData%\TunnelHop\logs\` | Service logs | SYSTEM, Administrators |
| `%LocalAppData%\TunnelHop\` | UI-only preferences (window, theme) | user |

These access rules keep the files from being read directly. The pipe, though, accepts every
interactive user (§2.2), and an export (§3.6) hands out a bundle's configs and, when asked, its
sign-ins: any user signed in to the PC can export them, administrator or not.

---

## 3. Configuration bundle

### 3.1 Layout

```text
bundle.zip
├── manifest.json
├── wireguard/
│   ├── ua-kyiv-01.conf
│   └── ua-kyiv-02.conf
└── openvpn/
    ├── ua-kyiv-01.ovpn
    └── auth.txt          # optional, referenced by `auth-user-pass auth.txt`
```

Only `manifest.json`, `wireguard/**` and `openvpn/**` are accepted.

Entries may be encrypted with AES (the WinZip AE-2 format), as a password-protected export
writes them (§3.6); the import then needs the password. Entries encrypted with the older
ZipCrypto are refused, whatever the password: that cipher is broken.

### 3.2 Manifest

Schema: [`manifest.schema.json`](manifest.schema.json).

```json
{
  "schema_version": "1",
  "bundle_name": "Ukraine Server Cluster",
  "protocols": ["wireguard", "openvpn"],
  "rotation": {
    "enabled": true,
    "strategy": "random",
    "interval_minutes": 15,
    "on_disconnect": "reconnect_random",
    "reconnect_grace_seconds": 20
  },
  "profiles": [
    { "id": "ua-wg-01",   "name": "Kyiv #1 (WG)",      "protocol": "wireguard", "file": "wireguard/ua-kyiv-01.conf" },
    { "id": "ua-wg-02",   "name": "Kyiv #2 (WG)",      "protocol": "wireguard", "file": "wireguard/ua-kyiv-02.conf" },
    { "id": "ua-ovpn-01", "name": "Kyiv #1 (OpenVPN)", "protocol": "openvpn",   "file": "openvpn/ua-kyiv-01.ovpn" }
  ]
}
```

| Field | Rule |
|---|---|
| `schema_version` | Must be `"1"`. |
| `bundle_name` | 1–100 characters. |
| `protocols` | Optional; the protocols rotation may pick from. Default: every protocol a profile uses. Must not be empty. |
| `rotation` | Optional; every field has a default. |
| `rotation.enabled` | Default `true`. |
| `rotation.strategy` | `"random"` (the only value in v1). |
| `rotation.interval_minutes` | 1–1440, default 60. |
| `rotation.on_disconnect` | `"reconnect_same"`, `"reconnect_random"` (default) or `"stay_down"`. |
| `rotation.reconnect_grace_seconds` | 5–300, default 20. How long a tunnel may stay in a reconnecting state before it counts as down. |
| `profiles` | 1–500 entries. |
| `profiles[].id` | `^[a-z0-9-]{1,40}$`, unique within the bundle. |
| `profiles[].name` | 1–100 characters. |
| `profiles[].protocol` | `"wireguard"` or `"openvpn"`. |
| `profiles[].file` | Relative path, `/`-separated, under `wireguard/` for WireGuard and `openvpn/` for OpenVPN; must exist in the archive. |
| `credentials` | Optional; OpenVPN sign-ins, as an export with them writes it (§3.6). Not empty. |
| `credentials.default` | `{ "username", "password" }` for every OpenVPN profile without its own. |
| `credentials.profiles` | Profile id → `{ "username", "password" }`; the id must be an OpenVPN profile of this bundle. |
| `…username`, `…password` | 1–256 characters, no line breaks or NUL: each becomes one line of OpenVPN's management protocol. |

Unknown fields anywhere are an error. `bundle_id` is not part of the manifest: it is the first
16 hex characters of the SHA-256 of the zip bytes.

### 3.3 Import

1. **Archive limits.** ≤ 20 MB compressed, ≤ 500 entries, ≤ 50 MB uncompressed, each entry's
   compression ratio ≤ 100.
2. **Entry names.** Rejected: absolute paths, drive letters, `..` segments, backslashes,
   empty segments, symlinks, names outside the allowed top-level entries, and names that
   collide after case-folding (Windows file systems are case-insensitive).
3. **Staging.** Extract to `bundles\.staging-<random>\`, validate and sanitize everything, then
   rename to `bundles\<bundle_id>\`. On any error the staging directory is deleted and the user
   sees every error found, each with its file and line.
4. **Re-import** of the same zip is a no-op that returns the existing `bundle_id`.
5. **Password.** When entries are encrypted, the service answers that a password is needed
   (or that the one given is wrong) before anything is written; the UI asks for it and sends
   the same bytes again with it. The password is never stored.
6. **Sign-ins in the manifest** go into DPAPI secrets like an `auth.txt` (§3.4): the default
   as the bundle default, the others per profile. The installed `manifest.json` is written
   without them. A profile signed in by both its `auth.txt` and the manifest is refused.

### 3.4 Config sanitizing

Configs run with LocalSystem privileges, so anything in them that can execute code or touch
files is refused.

**OpenVPN** — an allowlist. A directive not on it is an error with its line number. The
tokenizer follows OpenVPN's own quoting and backslash rules, so `"up" "cmd"` is recognised as
`up`.

Allowed: `client`, `dev`, `dev-type`, `proto`, `remote`, `remote-random`, `resolv-retry`,
`nobind`, `persist-key`, `persist-tun`, `remote-cert-tls`, `cipher`, `data-ciphers`,
`data-ciphers-fallback`, `auth`, `tls-version-min`, `tls-cipher`, `tls-ciphersuites`, `tls-auth`
(inline only), `tls-crypt` (inline only), `tls-crypt-v2` (inline only), `key-direction`, `verb`,
`mute`, `auth-user-pass`, `auth-nocache`, `allow-compression`, `comp-lzo` (only `no`),
`pull-filter`, `redirect-gateway`, `block-ipv6`, `ping`, `ping-restart`, `connect-retry`,
`connect-retry-max`, `server-poll-timeout`, `float`, `mssfix`, `tun-mtu`, `fragment`, `sndbuf`,
`rcvbuf`, `verify-x509-name`, `explicit-exit-notify`, `port`, `lport`, `windows-driver`,
`reneg-sec` (one number), `setenv opt block-outside-dns` and `setenv CLIENT_CERT 0` (those exact
forms only), `block-outside-dns`.

Inline blocks allowed: `<ca>`, `<cert>`, `<key>`, `<tls-auth>`, `<tls-crypt>`, `<tls-crypt-v2>`.
Any other inline block is an error.

`auth-user-pass <file>` must name a file inside the bundle, resolved relative to the config's
own directory. At import its two lines (username, password) are moved into a DPAPI secret, the
plaintext file is deleted, and the directive is rewritten to bare `auth-user-pass`; credentials
are then supplied over the management interface.

A bare `auth-user-pass` (no file), as ProtonVPN ships its configs, is accepted. The import reports
the profile as needing credentials; the UI asks once for a username and password, which apply
to every such profile in the bundle unless set per profile, and the service stores them as a
DPAPI secret. Until then the profile is never picked for rotation, and connecting to it by name
is refused with "needs credentials".

Each config must contain at least one `remote`.

**WireGuard** — `[Interface]` and `[Peer]` sections only. `PreUp`, `PostUp`, `PreDown`,
`PostDown` and `Table` are errors. Each `[Peer]` needs an `Endpoint`.

**Endpoints** of every profile (`Endpoint` for WireGuard; `remote host [port] [proto]` for
OpenVPN, with `port` and `proto` defaults applied) are extracted at import for the kill-switch.

### 3.5 Managing and editing bundles

- **Listing.** The service reports every installed bundle (id, name, profiles) and which one is
  active.
- **Deleting** removes the bundle's directory and its stored credentials. Deleting the active
  bundle disconnects first and leaves no bundle active.
- **At most 20 bundles** are installed at once; importing a 21st is refused with "delete a
  bundle first".
- **A bundle from config files.** Providers hand out single `.conf` and `.ovpn` files, not
  bundles, so the user can start from those:
  1. With no bundle active, the files the user gives (as for **Add** below) become a new
     bundle with a name the user chooses (default "My servers"). The service builds its
     manifest and zip, imports it through §3.3 and §3.4 unchanged, and makes it the active
     bundle, unless a block left by a crash is in place: then it is only installed, since
     selecting would lift the block. With a bundle active, the window adds the files to that
     bundle instead; a `CreateBundle` request sent then (`ctl create`) installs the new
     bundle beside it and leaves the active one and its tunnel alone.
  2. An imported zip with no `manifest.json` that holds `.conf`/`.ovpn` files is treated as
     those files, whatever folders they sit in, and becomes a bundle called "My servers". Any
     other file in such a zip refuses it. The archive limits of §3.3 apply.
- **Editing servers.** A bundle stays immutable: its id is the hash of its zip. Adding or removing
  servers therefore produces a **new bundle**, which replaces the old one:
  1. **Add:** the user gives one or more `.conf` (WireGuard) or `.ovpn` (OpenVPN) files, the
     protocol following the extension, each with a display name (default: the file name
     without its extension). The
     profile id is derived from the file name, made to match `^[a-z0-9-]{1,40}$` and unique
     within the bundle (`-2`, `-3`, … on a clash). A protocol not yet in an explicit
     `protocols` list is added to it.
  2. **Remove:** by profile id. A bundle keeps at least one profile.
  3. The service rebuilds the zip from the bundle's installed manifest and configs plus the
     change, deterministically (the same edit gives the same zip), and imports it through
     §3.3 and §3.4 unchanged: every check an imported bundle passes, an edited one passes too.
  4. Stored credentials move to the new id: the bundle default, and each surviving profile's
     own. A profile added with a bare `auth-user-pass` asks for credentials like an imported
     one (§3.4).
  5. The old bundle is deleted. If it was active, the new one becomes active. If a tunnel was
     up, the service moves to a tunnel of the new bundle without lifting the kill-switch: an
     edit never opens a window for traffic outside the tunnel. It reconnects to the same server
     when that server is still in the bundle, so that adding a server does not change the
     public IP; it rotates to another only when the server was removed or one attempt to
     reconnect fails.
- The UI never reads a bundle's files (they hold private keys) except through an export
  (§3.6); for an edit it sends the new files' bytes and receives the result, as an import does.

### 3.6 Export

The user can export an installed bundle to a zip in the format of §3.1, to keep or to import on
another PC.

- The service builds it from the installed manifest and the sanitized configs, the way an edit
  rebuilds a bundle (§3.5): without sign-ins or a password, a bundle made or edited in TunnelHop
  exports to the very zip it was installed from, so importing it again finds it already there.
- **Sign-ins** (on by default) go into the manifest's `credentials` (§3.2): the bundle default,
  and each OpenVPN profile's own where it differs from the default. They are read from the
  DPAPI secrets only for this. Without them, the import asks for them again.
- **Password** (offered and recommended, not required): every entry is encrypted with AES-256.
  Windows Explorer cannot open such a zip; 7-Zip, WinRAR and TunnelHop can.
- The file holds the servers' private keys, and maybe sign-ins in plain text when unprotected:
  the UI says so before writing it, and names the unprotected choice on the button.
- The service answers with the bytes and a file name (the bundle name, made a valid Windows
  file name); it never writes the file, and nothing changes: not the bundle, its secrets, nor
  the tunnel. The log records the export, never its content.
- **Who can export:** any interactive user, as for every other request, administrator or not.
  The keys and sign-ins are only as private as the accounts on the PC: on a shared PC, another
  account can export them. Decided with the developer; the UI runs unelevated, so an
  administrators-only export would not be reachable from the window.

---

## 4. Behaviour

### 4.1 Driver interface

```rust
#[async_trait]
pub trait VpnDriver: Send + Sync {
    async fn connect(&self, profile: &ResolvedProfile) -> Result<TunnelHandle, DriverError>;
    /// Returns only after teardown is confirmed.
    async fn disconnect(&self, handle: &TunnelHandle) -> Result<(), DriverError>;
    async fn status(&self, handle: &TunnelHandle) -> Result<TunnelStatus, DriverError>;
    fn events(&self) -> broadcast::Receiver<TunnelEvent>;
    /// Find tunnels left by a previous run of the service.
    async fn reconcile(&self) -> Result<Vec<TunnelHandle>, DriverError>;
}
```

`ResolvedProfile` carries the absolute config path, the generated tunnel name and the
endpoints resolved to IP addresses.

### 4.2 WireGuard driver

- `wireguard.exe` is found under `%ProgramFiles%\WireGuard\`; its version comes from the file's
  version resource.
- **Tunnel name:** `th-` followed by the first 12 hex characters of
  SHA-256(`bundle_id` + `/` + `profile_id`). WireGuard derives the service name from the file
  name and requires `^[a-zA-Z0-9_=+.-]{1,32}$`; a generated name also keeps two bundles that both
  ship `ua-kyiv-01.conf` from colliding. The config is copied to `tunnels\<name>.conf` with
  `Endpoint` rewritten to the resolved IP.
- **Connect:** `wireguard.exe /installtunnelservice <absolute path>`, then poll the service
  `WireGuardTunnel$<name>` until `SERVICE_RUNNING` (15 s timeout).
- **Disconnect:** `wireguard.exe /uninstalltunnelservice <name>`, then poll until the service no
  longer exists (15 s timeout).
- **Reconcile:** enumerate services matching `WireGuardTunnel$th-*`. Tunnels without the `th-`
  prefix belong to the user and are never touched.
- `HKLM\Software\WireGuard\DangerousScriptExecution` is never set.

### 4.3 OpenVPN driver

- `openvpn.exe` is found via `HKLM\SOFTWARE\OpenVPN\exe_path`, falling back to
  `%ProgramFiles%\OpenVPN\bin\`. `openvpn --version` must report ≥ 2.6.0.
- **Connect:** spawn, suspended, inside a Job Object with `KILL_ON_JOB_CLOSE`:

  ```
  openvpn.exe --config <abs> --management 127.0.0.1 <random free port> <password file>
              --management-hold --management-query-passwords --auth-nocache
              --connect-retry-max 3
  ```

  The password file holds 32 random bytes (hex), lives in `secrets\`, and is deleted once the
  management client has authenticated. The client then sends `state on` and `hold release`,
  answers `>PASSWORD:Need 'Auth'` from the stored credentials, and maps `>STATE:` lines:
  `CONNECTED` → up, `RECONNECTING` → reconnecting, `EXITING` → down.
- **Disconnect:** `signal SIGTERM` over management; if the process has not exited after 10 s,
  terminate the job.

### 4.4 Kill-switch

The service keeps its own WFP provider and sublayer. All filters are persistent, so they
survive a service crash.

- **Engage(endpoints):** permit loopback, DHCPv4 (UDP 67/68), DHCPv6 (UDP 546/547), ICMPv6
  neighbour discovery (types 133–137) and each VPN endpoint (IP, port, protocol); block all other
  IPv4 and IPv6 traffic, LAN included.
- **Allow interface(LUID):** permit traffic on a tunnel interface. **Revoke** removes it.
- **Disengage:** remove every filter in the sublayer.
- **On service start:** if filters exist and no tunnel is up, they stay and the state is
  `Blocked`. The user can choose "Disconnect & unblock".

### 4.5 Rotation

Triggered by the interval timer, by "Rotate Now", or by the current tunnel being down (or
reconnecting longer than `reconnect_grace_seconds`) when `on_disconnect` is not `stay_down`.
The timer and "Rotate Now" need a second usable profile (as in step 1): with one, the timer
does not fire and "Rotate Now" is refused, since a rotation would only drop the tunnel and
connect the same server again. The status reports this (`rotatable`); the tray and the
window grey the rotation controls out and keep showing the stored settings, which apply again
once there is a second profile.

1. **Candidates:** profiles whose protocol is in `protocols`, whose runtime is available and
   which have credentials if they need them, minus the current profile. If none are left,
   reconnect the current profile. `reconnect_same` always picks the current profile.
2. Pick one uniformly at random, preferring profiles whose server hosts differ from the current
   profile's: providers route several exits through one entry address.
3. Resolve its endpoints while the old tunnel is still up.
4. Engage the kill-switch with the old and new endpoints; revoke the old interface; disconnect
   the old tunnel.
5. Connect the new tunnel; allow its interface.
6. **Probe** the public IP: `https://api.ipify.org`, then `https://ipinfo.io/ip`, 5 s timeout
   each. The result must parse as an IP and differ from the ISP address (recorded before every
   connection that starts with no tunnel and no kill-switch). For a timer or "Rotate Now"
   rotation with more than one usable profile it must also differ from the previous VPN
   address; a tunnel that keeps it is torn down and counts as a soft failure.
7. If connect or probe fails, try another candidate — at most 3 attempts in total. If every
   failure was soft, reconnect the first of them and stay `Connected`, telling the user the IP
   did not change. Otherwise the state is `Blocked`: the kill-switch stays engaged and the UI
   shows an alert. A lost tunnel's reconnect, a profile the user picked, and a one-profile
   bundle never apply the different-address rule.
8. Publish the new status (profile, IP, state, kill-switch) to the UI.

The user's choices in the tray — auto-rotation on/off and the interval — are stored in
`settings.json` and take precedence over the manifest's defaults.

---

## 5. UI

- **Window:** closing it hides it to the tray. It opens 600×780 logical pixels, tall enough for
  the view without servers in every language with no scrollbar; on a screen whose work area is
  shorter it opens as tall as fits, fully on screen. A size the user picks stays for that run.
- **Language:** the app's own text (the window, its dialogs, the tray menu, the file pickers
  and its own messages, such as a file it cannot read or a service it cannot reach) is shown
  in the first of the user's Windows display languages the app has: English, Ukrainian,
  Russian, Spanish, French, German, Portuguese, Italian, Polish, Simplified Chinese or
  Japanese; English otherwise. It is decided when the app starts. The texts are
  `app/locales/<tag>.json`, one file per language, read by the window and the tray alike.
  What the service says (why a connect failed, the lines of an import error, an alert) is
  English and shown as it is, in the window and in notifications alike, as are
  `th-service`'s command line and the logs. The menu and messages below are given in
  English. The installer and the uninstaller follow Windows' language the same way, in the
  same eleven languages.
- **Dashboard:** bundle, profile, protocol, public IP, state, kill-switch state; bundle import
  by drag-and-drop or file picker, with the list of import errors. After an import that left
  OpenVPN profiles without credentials, a prompt asks for them; the profile list marks any
  profile still waiting, with an action to set them. A profile whose runtime is missing or
  too old is marked *Unavailable*; the mark opens an explanation of which program is needed
  (for OpenVPN: the Community edition, not OpenVPN Connect) and where to download it. The app
  opens no links: the address is shown to copy. The explanation closes once the runtime is
  found.
  - **Controls:** Connect (a random profile, or the one picked in the profile list), Rotate
    Now, and Disconnect & unblock.
  - **Bundles:** every installed bundle, the active one marked; switch to another, export one
    (§3.6), or delete one (§3.5). A protected bundle being imported asks for its password.
  - **Servers:** add `.conf`/`.ovpn` files to the active bundle by picker or drag-and-drop,
    each with an editable name, and remove a server from the profile list (§3.5). With no
    bundle active the same files make a new bundle, named in the same dialog; the empty
    window offers this first.
  - Errors from the service (a refused import, a failed connect, a rejected edit) show in the
    window, each with its file and line where there is one.
  - **About:** a (?) in the status card's corner opens the app's version, licence (MIT or
    Apache-2.0), where its third-party notices are, and its project, releases and issues pages
    on GitHub, each address shown to copy, as above.
- **Tray menu:**
  - Status: `Connected: <profile> (<IP>)`, `Blocked`, or `Disconnected`
  - Rotate Now
  - Auto-Rotation (checkbox)
  - Interval ▸ 15 min · 30 min · 1 h · 2 h · 4 h
  - Disconnect & unblock
  - Open Dashboard
  - Exit — disconnects, disengages the kill-switch, and quits the UI
- **Autostart:** per-user `Run` key; possible because the UI is not elevated.
- Runtimes below the minimum version are shown as "runtime too old" and their profiles are
  disabled.

---

## 6. Lifecycle and security

- **Service stop or system shutdown** (`SERVICE_CONTROL_STOP`, `SERVICE_CONTROL_PRESHUTDOWN`):
  disconnect, disengage, exit.
- **Service crash:** the kill-switch stays (fail closed); the next start reconciles WireGuard
  tunnel services and the OpenVPN job.
- **Uninstall:** disconnect, disengage, remove the service and `%ProgramData%\TunnelHop`. If that
  fails or cannot be started, the uninstaller says so and deletes nothing, so that it can be run
  again. Only when `th-service.exe` is already gone does it remove the rest regardless.
- **Install folder:** the service runs as LocalSystem from it, so only SYSTEM and
  Administrators may write there, whichever folder the administrator chose. Before any file
  is copied, the installer makes the folder Administrators' and replaces its permissions:
  SYSTEM and Administrators full control, Users and app packages read and execute, nothing
  inherited. If that fails, nothing is installed.
- **Pipe access** is limited by its security descriptor; every request is validated and size
  limited.
- **No code from configs is ever executed** (§3.4).
