# Linux Defender

A Windows Security / Microsoft Defender–style antivirus interface for Linux, written entirely in Rust.

The UI is in English and deliberately mimics the Windows 11 Security app: dark Fluent layout, left navigation, protection tiles, scan history, quarantine, signature database page, firewall/AppArmor/device pages, a web-protection page, a self-hosted VPN page and a drag-and-drop analysis view.

## Features

- **On-demand scans** of a file, a folder or the whole machine.
- **Fast parallel scanner** with a persistent hash cache (a second scan of unchanged files is nearly instant).
- **Large signature databases**
  - Native `hdb`, `hsb`, `msb`, `mdb`, `ndb`, `ldb`, `fp`, CSV, TXT and JSON feeds.
  - ClamAV `.cvd` / `.cld` containers are extracted and loaded directly.
  - `--update` downloads the official ClamAV `main.cvd` + `daily.cvd` when `freshclam` is absent. In the supplied demo environment this yields **540k+ hashes, 92k+ content patterns and ~1k trusted false-positive hashes**.
  - File-size aware hash matching: a hash published for a specific size can no longer match an unrelated file (for example an empty file).
  - Demo EICAR database generated automatically so detection can be tested offline.
- **Static analysis**: SHA-256/SHA-1/MD5, ELF/PE headers, imports, sections, entropy, readable strings, obfuscation and behavioural rules.
- **ThreatNet-Lite**: a tiny local MLP (40 → 24 → 12 → 1, **1,297 parameters**, embedded JSON weights) used as a risk/severity signal. No network, no GPU, negligible RAM. It is **not** an LLM and it does not replace signatures.
- **Drag & drop**: drop a file or folder on the window (or paste an absolute path) to analyze it. Dropped folders get a recursive scan.
- **Automatic sandbox detonation**: suspicious executable files/scripts are automatically run inside `bubblewrap` when the option is enabled (on by default). The sandbox has:
  - no network by default,
  - hidden `/home`, `/root`, `/run`,
  - read-only system mounts,
  - tmpfs `/tmp`,
  - RAM/CPU/file-size/process limits,
  - disposable working copy, artefact collection, then destruction.
- **Encrypted quarantine** using ChaCha20-Poly1305, with restore and delete actions.
- **History** persisted as JSON, plus opt-in automatic quarantine of high/critical detections.
- **Web protection**
  - Watches the download folders and analyses each new file as soon as it is complete; partial files (`.part`, `.crdownload`, `.tmp`, …) are skipped.
  - Compares visited hostnames from the local browser history (Firefox, Chrome, Chromium, Edge, Brave, Vivaldi) with a malicious-domain blocklist.
  - Shows a desktop notification and a short in-app banner — **“Potentially dangerous website”** — without blocking the browser.
  - The blocklist can be refreshed from the Web protection page or with `--update-web`. Everything stays local; only the blocklist file is downloaded.
- **Self-hosted VPN & privacy page**
  - Ten base locations: Canada, Japan, Mexico, Netherlands, Norway, Poland, Romania, Singapore, Switzerland and United States.
  - Import **your own** WireGuard (`.conf` / `.wg`) or OpenVPN (`.ovpn`) client profiles and assign them to locations.
  - Connect/disconnect through NetworkManager (`nmcli`): WireGuard is native, OpenVPN uses the optional `network-manager-openvpn` plugin.
  - No paid VPN provider, no account, no bundled servers. Optional WireGuard handshake verification when `wg` is installed.
  - Generate ten paired client/server WireGuard bundles with `scripts/vpn/generate-deployment.sh`; deploy them to your own servers and finalize the imported profiles in one command.
- **Proton VPN (free) integration**
  - Detects the official `proton-vpn-cli` and shows sign-in/connect/disconnect controls directly in the VPN page.
  - Shows connection/session status and remaining time (Proton Free has no time cap, displayed as unlimited).
- **Firewall configuration**
  - Firewall & network protection page detects `ufw`/`firewalld` status and rules.
  - UFW controls: enable/disable, default inbound/outbound policy, add allow/deny/reject/limit rules (port/protocol/source).
- **Quick local AI interpretation for suspicious files**
  - For suspicious detections, Linux Defender adds a local heuristic "AI note" (file location, game/app context, purpose/risk hints).
  - Runs locally in the scan pipeline (no cloud). Known game/anti-cheat paths (Steam/Proton/Wine/EAC/BattlEye, etc.) are de-emphasized to reduce false positives; real signature matches still apply.
- **CLI** for scripting and headless machines.

## Install (Debian 13 / trixie)

### Option A — Debian package (amd64)
```bash
sudo apt install ./linux-defender_1.0.0_amd64.deb
```

### Option B — Universal installer (Debian 13)
The universal installer includes a prebuilt `linux-amd64` binary and falls back to building from source on other architectures (requires Rust/cargo).

```bash
tar xf linux-defender-1.0.0-debian13-universal.tar.gz
cd linux-defender-1.0.0-debian13-universal
sudo ./install.sh
```

Recommended packages:
```bash
sudo apt install bubblewrap clamav-freshclam network-manager ufw zenity wireguard-tools libnotify-bin
```
Optional:
```bash
sudo apt install network-manager-openvpn proton-vpn-cli
```

## Build from source

```bash
cd linux-defender
cargo build --release
./target/release/linux-defender
```

Requirements: Rust 1.80+ and Linux with a working X11/Wayland session. `bubblewrap` is required for the sandbox (`sudo apt install bubblewrap`).

First launch creates the demo signature database. To download the real ClamAV databases:

```bash
./target/release/linux-defender --update
./target/release/linux-defender --db-info
```

The first load of the full ClamAV database takes a few seconds and uses roughly 600 MB of RAM; cached subsequent scans are much faster. The engine itself is comfortable on a 4 GB machine.

## CLI

```bash
linux-defender                         # GUI
linux-defender --scan /path            # scan a file or folder
linux-defender --scan /path --deep     # force deep analysis of every file
linux-defender --scan /path --json     # machine-readable report
linux-defender --update                # download/extract official CVDs
linux-defender --update-web            # refresh the malicious-site blocklist
linux-defender --db-info               # database statistics
linux-defender --vpn-status            # VPN locations, profiles and live status
linux-defender --vpn-import file.conf --vpn-location CA   # import + assign a profile
linux-defender --vpn-connect vpn-canada    # bring a profile up
linux-defender --vpn-disconnect vpn-canada # bring a profile down
linux-defender --sandbox ./sample.sh   # run a sample in bubblewrap
linux-defender --quarantine-list       # list quarantined items
linux-defender --restore-all           # restore everything from quarantine
linux-defender --restore <id>          # restore one quarantined item
```

Environment variables:

| Variable | Purpose |
| --- | --- |
| `LDEF_HOME=/tmp/ld` | Portable data/config root (useful for tests) |
| `LDEF_PAGE=settings` | Start the GUI on a given page (`home`, `protection`, `analyze`, `quarantine`, `databases`, `firewall`, `web`, `vpn`, `appcontrol`, `device`, `settings`) |
| `LDEF_SCAN=/path` | Analyze a file/folder at startup |
| `LDEF_SANDBOX=/path` | Detonate a file at startup |
| `LDEF_HISTORY=/a:/b` | Colon-separated browser history files to watch (overrides auto-detection) |

## Install (optional)

```bash
./scripts/install.sh
```

This installs the release binary to `~/.local/bin`, a desktop entry, an icon, and user systemd units for a daily scan. Enable the timer with:

```bash
systemctl --user enable --now linux-defender-scan.timer
```

### GNOME Settings shortcut (optional)

GNOME 48 has no third-party panel API, so this adds a row inside the existing
**Settings → Privacy & Security** panel through a resource override and a small
`gnome-control-center` wrapper (uses `sudo`):

```bash
./scripts/install-settings-integration.sh
```

An **Antivirus & VPN** group with two **Open** buttons then appears in
Privacy & Security:

- **Linux Defender** opens the antivirus dashboard.
- **VPN & privacy** opens the self-hosted VPN page directly (`linuxdefender://vpn`).

The buttons use the `linuxdefender://` URI handler. Remove the integration with:

```bash
./scripts/uninstall-settings-integration.sh
```

The installer aborts without changing anything if the panel layout is unknown.
After a `gnome-control-center` update, rerun the installer to regenerate the
override; until then Settings keeps working normally (the stale override is
ignored automatically).

## VPN & privacy (self-hosted)

Linux Defender includes a VPN page with ten base locations, but **it does not
provide VPN servers or credentials**. The tunnels are yours: run WireGuard or
OpenVPN on a small VPS, a home router or a Raspberry Pi, then import the client
profile into Linux Defender. One server is needed per location you want to use.

Requirements:

- NetworkManager and `nmcli` (standard on most desktop distributions).
- WireGuard support is built into NetworkManager.
- For OpenVPN profiles, install the plugin:
  `sudo apt install network-manager-openvpn` (then reopen Settings / the app).

### GUI workflow

1. Open **VPN & privacy** in the sidebar.
2. Generate a client profile on your own server, then either:
   - type its path and click **Import profile**, or
   - click **Browse…**, or
   - drag and drop the `.conf`, `.wg` or `.ovpn` file onto the window.
3. Choose the matching location before importing (for example **Canada — Montréal**).
4. Click **Connect** next to the location. **Disconnect** stops the tunnel.

Assignments are stored in `~/.config/linux-defender/vpn.json` (or
`$LDEF_HOME/config/vpn.json`) and survive restarts. NetworkManager owns the
actual profiles, so they also appear in the system network settings.

### Minimal WireGuard server example

On a machine you control (replace the client key and IPs as needed):

```bash
sudo apt install wireguard
umask 077
wg genkey | tee server.key | wg pubkey > server.pub
wg genkey | tee client.key | wg pubkey > client.pub

# /etc/wireguard/wg0.conf on the server
cat <<EOF | sudo tee /etc/wireguard/wg0.conf
[Interface]
Address = 10.8.0.1/24
ListenPort = 51820
PrivateKey = $(cat server.key)

[Peer]
PublicKey = $(cat client.pub)
AllowedIPs = 10.8.0.2/32
EOF

sudo systemctl enable --now wg-quick@wg0
```

Client profile to import into Linux Defender:

```ini
[Interface]
PrivateKey = <contents of client.key>
Address = 10.8.0.2/32
DNS = 1.1.1.1

[Peer]
PublicKey = <contents of server.pub>
Endpoint = <server-public-ip>:51820
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
```

Repeat on another server for each additional location. If `wg` is installed,
the status card also reports whether a handshake happened in the last three
minutes, so an unreachable endpoint is visible instead of silently pretending
to be connected.

### Generate all ten locations at once

If you do not want to hand-write ten keypairs and server configs, generate a
complete deployment:

```bash
./scripts/vpn/generate-deployment.sh          # add --force to regenerate
```

This creates `~/.config/linux-defender/vpn-deploy/` with permissions `700`
(directories) and `600` (keys):

```text
clients/CA.conf … clients/US.conf   client profiles, one per location
servers/CA/ … servers/US/           wg0.conf + install.sh per server
locations.tsv                       catalog, subnets and profile names
endpoints.tsv                       CODE|server-public-ip
servers.tsv                         CODE|user@host (optional SSH deployment)
```

Every location gets unique keys, its own `10.8.<n>.0/24` tunnel and UDP/51820.
The files are private: keep this directory out of version control, and use
`--force` only when you accept that old keys stop working.

**1. Deploy the server bundles.** Fill `servers.tsv` and automate it over SSH:

```bash
# Format: CODE|user@host|optional-port|optional-private-key
# CA|root@203.0.113.10
# JP|ubuntu@198.51.100.20|2222
./scripts/vpn/deploy-remotes.sh --dry-run
./scripts/vpn/deploy-remotes.sh
```

`install.sh` installs WireGuard, enables IPv4 forwarding/NAT, opens UDP/51820
in ufw/firewalld when present, starts `wg-quick@wg0` and prints the public IP.
Allow UDP/51820 in the provider's firewall or security group as well.

Manual alternative:

```bash
scp -r ~/.config/linux-defender/vpn-deploy/servers/CA root@<server>:/tmp/ld-vpn-CA
ssh root@<server> 'sudo /tmp/ld-vpn-CA/install.sh'
# Then record the printed IP in endpoints.tsv:  CA|203.0.113.10
```

**2. Import and assign the profiles.** Fill `endpoints.tsv` (or let
`deploy-remotes.sh` fill it), then run:

```bash
./scripts/vpn/finalize-deployment.sh --test        # all configured locations
./scripts/vpn/finalize-deployment.sh --only CA     # a single location
./scripts/vpn/finalize-deployment.sh --force       # re-import after an IP change
```

The script substitutes the real endpoint, imports the profile into
NetworkManager as `vpn-<country>`, assigns it to the matching location, and
writes the resolved profile back to `clients/<CODE>.conf`. With `--test` it
connects each profile, pings the server's tunnel address, then disconnects.
Imported profiles are set to `connection.autoconnect no`, so they never take
over the default route until you click **Connect**.

Locations whose endpoint cell is empty are skipped and stay **Not configured**.
Nothing in this workflow creates a server: a tunnel works only after each
endpoint points to a machine you control.

### CLI

```bash
linux-defender --vpn-status
linux-defender --vpn-import ./wg-canada.conf --vpn-location CA
linux-defender --vpn-assign CA --vpn-connection vpn-canada
linux-defender --vpn-connect vpn-canada
linux-defender --vpn-disconnect vpn-canada
linux-defender --vpn-delete vpn-canada
```

## Project layout

```
src/app.rs                 egui GUI
src/ui.rs                  Fluent-style theme, custom drawn icons/shield
src/main.rs                CLI and entry point
src/engine/scanner.rs      parallel scanner, cache, progress events
src/engine/signature.rs    hash/pattern/logical signature engine
src/engine/database.rs     ClamAV/CVD/CSV/JSON loaders + updater
src/engine/heuristics.rs   static analysis and risk scoring
src/engine/ml.rs           ThreatNet-Lite inference and triage
src/engine/sandbox.rs      bubblewrap isolation
src/engine/quarantine.rs   encrypted quarantine
src/engine/vpn.rs          self-hosted VPN catalog, nmcli profiles/status
assets/threatnet.json      embedded model weights
tools/train_model.py       synthetic training script
scripts/                   demo, install, desktop and systemd files
```

## Honest limitations

- **No real-time protection.** Files are checked on demand (GUI, CLI, or the optional systemd timer), plus the polling web-protection watcher described below. A fanotify/inotify agent is not included.
- **Web protection only observes.** It reads hostnames from your local browser history and matches the new download files against the signature engine. It does not read page content, does not inspect HTTPS traffic, does not block or close the page, and cannot see private/incognito windows or history written by browsers that lock their database while running. Desktop notifications need `notify-send` (libnotify) and a notification daemon. The malicious-domain list is only as good as its source, so false positives and misses are possible — it is a warning, not a guarantee.
- **ClamAV compatibility is partial.** Hashes, official `.hdb/.hsb/.msb/.mdb/.fp` and simple `.ndb/.ldb` patterns are supported. Advanced ClamAV signatures that need PE entry-point/section-relative offsets or complex wildcard/PCRE expressions are skipped rather than guessed; this avoids false positives. Malware that is only covered by such content signatures may be missed even though its hash is present in the database.
- **ThreatNet-Lite is a small synthetic-data MLP**, useful as an explainable severity signal and demonstration of local inference. It is not a production malware classifier and can be wrong. Deep-analysis selection also uses transparent rules (executables, scripts, archives, recent files).
- **Sandboxing is best effort.** `bubblewrap` must be installed and user namespaces enabled. A kernel/bwrap escape or a compromised host remains out of scope. Never detonate untrusted files outside the sandbox.
- **Quarantine encryption key is local** (`~/.local/share/linux-defender/quarantine/.key`). It protects against casual access, not against an attacker with your user/root privileges.
- **The VPN page is a control plane, not a VPN service.** You must supply and operate the WireGuard/OpenVPN servers. Linux Defender only imports profiles, assigns them to the ten base locations and asks NetworkManager to connect. It cannot create a server in a country or bypass an endpoint that is down. Kill-switch, DNS-leak protection and server provisioning are NetworkManager/system responsibilities and are not enforced by this app. Connection state mirrors NetworkManager; when `wg` is unavailable the app cannot verify the handshake.
- **False positives are possible.** Keep the auto-quarantine option off until you are comfortable with the engine; use exclusions and restore from quarantine if needed.

## Test samples

Create the standard EICAR test file (harmless to real systems, detected as malware):

```bash
./scripts/make-eicar.sh
```

A benign script that exercises heuristic detection and the sandbox is provided in `scripts/suspicious-sample.sh`. It only prints text and probes isolation; do not replace it with real malware.

## License

MIT — see [LICENSE](LICENSE).
