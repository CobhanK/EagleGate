# EagleGate
Application Firewall Plugin for OpenC3 COSMOS that protects the satellite downlink

## Setup
### OpenC3 COSMOS Setup 
1. Install Git, Docker Desktop
1. Install OpenC3 Cosmos Project from github (git clone https://github.com/OpenC3/cosmos.git)
1. cd cosmos
1. ./openc3.sh run (wait a sec as docker containers installed)
1. verify containers populated in Docker Desktop
1. View dashboard at http://localhost:2900

### EagleGate Setup
1. cd .. (Make sure you are just above inside cosmos directory)
1. git clone (this project)
1. ./EagleGate/eagle.sh build-core -v 1.0.1
- This will copy eaglegate into cosmos.
- And run ../openc3.sh cli rake build VERSION=1.0.1 from the copied folder, which packages the plugin into a .gem file
- -v sets the gem version (format 1.x.x, default 1.0.1). Use a higher version each time you upgrade the installed plugin
- Build commands:
  - `build-core`: the core firewall gem only
  - `build-sdls`: the SDLS plugin gem only
  - `build-core-sdls`: both plugin gems, no sidecar
  - `build-all`: both plugin gems and the CryptoLib sidecar Docker image
  - `build-sidecar`: the sidecar image only
- The gems are uploaded to COSMOS; the sidecar image is not (start it with `run-sidecar`)
- ./EagleGate/eagle.sh clean will remove from cosmos directory
- ./EagleGate/eagle.sh run | stop starts or stops the COSMOS containers; ./EagleGate/eagle.sh help lists all commands
1. Rules signing is automatic (`rules_signing` = `auto`, see "Rules signing" below). For a key from your own key management, create `EAGLEGATE_RULES_KEY` under **Secrets** in the COSMOS Admin Console and set `rules_signing` to `manual` in the next step
1. Navigate to Plugins in Cosmos Admin Dashboard
1. Add Plugin from file -> select the new .gem file in openc3-cosmos-eaglegate
1. With `manual` signing: open **EagleGate Firewall** and apply the rules once


## Firewall Rules
Rules live in `targets/EAGLEGATE/rules/firewall_rules.json` and are checked top to bottom; the first rule that fires decides. Each rule has a `type`, a `match` (which packets it applies to) and tunable `params`:

| Type | Filters on | Params |
|---|---|---|
| (structure) | Malformed CCSDS headers, oversized packets. Hardcoded, always runs first | `fw_max_length` in plugin.txt |
| `match` | APID, packet type, length, byte values; ALLOW or DENY | the `match` conditions |
| `range` | A value outside the spacecraft's documented limits | `offset`, `data_type`, `min`, `max` |
| `sequence` | Replayed or out-of-order packets (CCSDS sequence count) | `max_gap` |
| `rate` | Packets arriving faster than the beacon cadence | `min_interval` |
| `authenticity` | Missing or invalid SDLS-style MAC | `key_env`, `mac_bytes`, `spi` |
| `text` | Text fields (cFS file names, free text) holding a character, byte or substring the allowlist doesn't permit: control characters, escape sequences, shell and formula starts, hidden NUL data | `fields` (`name`, `offset`, `length`), `encoding` (`ascii`, `utf8`, `raw`), `profile` (`identifier`, `path`, `hex`, `numeric`, `printable`, `safe_text`, `custom`), `also_allow`, `also_deny`, `deny_substrings`, `padding`, `no_formula_start` |

Each type's params are documented on its class in `lib/eaglegate_rule_types.py`. The `text` rule checks only the fields you list, against an allowlist, and its reasons never repeat the field's content (details in `openc3-cosmos-eaglegate/targets/EAGLEGATE/README.md`, section 3). Apply edited rules on a live system with `EAGLEGATE/procedures/apply_firewall_rules.py`.

**Settings tab:** the EagleGate Firewall page keeps the rule set's settings on their own tab: default deny, enforcement (monitor mode), the first-packet rule, the spike warning thresholds and retention, plus the read-only Security settings card. They are still stored in the same rules file and applied with the rules (one review, one change reason, one audit entry). Decision C18.

**Monitor mode:** set Enforcement to `monitor` on the Settings tab, or mark one DENY rule `"monitor": true`. The firewall then delivers what it would deny and only records it ("WOULD DENY" in the quarantine). This lets you try new rules without losing telemetry. Every rules change is recorded in the audit log with a reason.

## Rules signing (auto by default)
The firewall signs every rule set it activates (HMAC-SHA256) and loads only a correctly signed one, so a rules file changed directly in the COSMOS bucket is refused. Decision C19. The plugin variable `rules_signing` picks where the key comes from:
- **`auto` (default): no setup.** EagleGate generates a random key the first time it needs one and keeps it in COSMOS's Valkey, which has its own credentials, separate from the bucket's. On first start it trusts the rules it finds once, signs them, and records that in the audit log (`SIGNING_BOOTSTRAP`). It detects changes made with the bucket's credentials; anyone who can read Valkey, or root on the host, could read the key.
- **`manual`:** the key comes from outside EagleGate, in the COSMOS secret `EAGLEGATE_RULES_KEY` (create it before the interface starts, e.g. `openssl rand -hex 32` or from your own key management), then apply the rules once from the page.
- **`vault`, `aws-kms`, `gcp-kms`:** an external key service (HashiCorp Vault or OpenBao Transit, AWS KMS, Google Cloud KMS) computes and checks the HMAC, so the key never enters COSMOS. Set `rules_kms_key` (and `rules_vault_addr` plus the secret `EAGLEGATE_VAULT_TOKEN`, or `rules_aws_region`), then apply the rules once. If the service is unreachable the firewall keeps the rules it already verified and refuses new ones (fail closed). Decision C20.
- **`off`:** no signing.

It is a deployment setting, not a day-to-day one: it is set when the plugin is installed or upgraded, and the page only shows it (read-only, **Settings** tab, **Security settings** card). **COSMOS keeps a variable's value from the previous install on upgrade**, so check it in the upgrade dialog. Setup, rotation and recovery are in `openc3-cosmos-eaglegate/targets/EAGLEGATE/README.md`, section 5.

## Quarantine review
Every rejected packet is stored with the reason, in capped Valkey streams per interface. Admins review them on the **Quarantine** tab of the EagleGate Firewall page (Tools menu):
- **List and filter:** set how many of the most recent entries to show, and filter by stage, rule, APID, review state or text.
- **Inspect:** expand an entry for its metadata, the CCSDS header and a hex/ASCII dump. Text is shown escaped.
- **Review:** mark entries reviewed, false positive, threat or dismissed, with a note.
- **Release:** send a wrongly rejected packet on into COSMOS. This is once per entry, audited, and the rules are not checked again.
- **Export:** download matching entries as JSON or pcap (for Wireshark). Each export is audited.
- **Audit log tab:** everything admins did and every rules change, newest first, with filters and a JSON export.
- **Retention:** how many entries are kept, and for how long, are on the **Settings** tab.
- **Flood protection** (decision C21): each kind of rejection (rule and APID) is stored in full up to a budget per window (default 20 per 60 s); the rest are counted and summarized in one entry, and logged the same way. Security rejections (authenticity, replay, text injection, the SDLS layer, and rules marked `"severity": "critical"`) go to a separate **critical** stream that a flood of other denials can't push out. Storing identical packets only once is an operator option (`quarantine_dedup`, off by default). Every packet is still judged and counted.

Operators see the last 10 rejections (no bytes) with the **`FIREWALLREJECTIONS`** Telemetry Viewer widget (`FIREWALLREJECTIONS EAGLEGATE` in a screen; it is on the shipped Firewall screen).

A **spike warning** compares each 10-second window's rejections with what is normal for the link. ELEVATED raises a COSMOS notification and SPIKE a COSMOS alert, through COSMOS's own limits system (`FIREWALL_STATUS SPIKE_STATE`). The thresholds are on the **Settings** tab.

The tab needs the `EAGLEGATE_QUARANTINE` microservice that the core plugin installs. Only COSMOS admins can use it; the COSMOS server decides. Details are in `openc3-cosmos-eaglegate/targets/EAGLEGATE/README.md` (sections 6–6c) and in decisions C5–C14 of `DECISIONS.md`.

## SDLS extension (`openc3-cosmos-eaglegate-sdls`)
A second plugin that sits in front of the firewall. It receives SDLS-protected CCSDS TM transfer frames, checks them (spacecraft and virtual channel, SPI binding, anti-replay, frame counts) and hands the packets to the firewall. Packet rules can then match on `"link": {"vcid": ..., "spi": ..., "protection": ...}`. Install the core plugin first; build with `./EagleGate/eagle.sh build-sdls -v 1.x.x` (or `build-core-sdls` for both plugins, `build-all` for both plugins and the sidecar). Setup, including NOS3, is in `openc3-cosmos-eaglegate-sdls/README.md`.

### CryptoLib sidecar (`openc3-cosmos-eaglegate-sdls/sidecar/`)
A Docker image (`eaglegate-sdls-sidecar`), not part of the gem: its sources live in the SDLS plugin folder, but `build-sdls` leaves them out of the gem and out of the copy in `cosmos/`. NASA CryptoLib verifies and decrypts the SDLS frames there; the keys stay in that container, and EagleGate talks to it over an HMAC-authenticated channel. Build, test and run it with `./eagle.sh build-sidecar | test-sidecar | sidecar-key | run-sidecar`.

For real SDLS keys, set `"key_source": "custom"` in the sidecar configuration and put the keys in `sidecar/secrets/sdls/keys.json`. Without that, it uses CryptoLib's published test keys, which are only for labs such as NOS3. Keys can be rotated without a restart with **Reload keys** on the Link status tab. Details are in `openc3-cosmos-eaglegate-sdls/sidecar/README.md`.

Design decisions, including the SDLS findings, are recorded in [DECISIONS.md](DECISIONS.md), and dependencies in [SBOM.md](SBOM.md).

## Tests
- Core: from `openc3-cosmos-eaglegate`, with the dev requirements installed: `pytest`; the tool page: `pnpm test`
- SDLS: from `openc3-cosmos-eaglegate-sdls`: `pytest` (uses the core plugin next to it)
- Sidecar: `./eagle.sh test-sidecar` (real CryptoLib, in Docker); without Docker, `pytest` in `openc3-cosmos-eaglegate-sdls` runs the plugin's tests and the sidecar tests that need no CryptoLib
