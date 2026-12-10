# EagleGate design decisions

This file records the design decisions behind EagleGate: what was chosen, the alternatives, and why. New decisions are added at the end of their section, with the date. Earlier choices are never rewritten; a reversal is added as a new decision that points back to the old one.

Each entry covers:
- **Decision:** what was chosen.
- **Instead of:** the alternatives that were turned down.
- **Why:** the reason.

## Standing principles

### P1. Maximum versatility for the end user (2026-11-09)
- **Decision:** when there is a policy choice, ship a sensible default and make the behaviour an admin setting in the rules file. The rules file is versioned, diffed and optionally signed. Checks that can never safely be turned off stay hardcoded, and the docs say which checks those are and why.
- **Instead of:** one hardcoded policy.
- **Why:** missions differ. The operator, not the plugin, should decide the trade-off between strictness and availability.

### P2. Minimal dependencies, with an SBOM (2026-11-09)
- **Decision:**
  - Add a package only when writing the code ourselves would be clearly worse.
  - Prefer the standard library, the browser, and what COSMOS already provides.
  - Record every dependency and its version in [SBOM.md](SBOM.md), in the same change that adds, removes or upgrades it.
  - Packages that COSMOS's own libraries already pull in (`@openc3/js-common`, `@openc3/vue-common`, including axios) are accepted as they are.
- **Why:** every package adds supply-chain attack surface.

### P3. Never invent cryptography (2026-11-15)
- **Decision:**
  - SDLS cryptography is NASA CryptoLib's.
  - Any other crypto uses standard constructions from the Python standard library (HMAC-SHA256, SHA-256).
  - Every crypto choice is put to the project owner before it is built.
- **Why:** home-made crypto is the classic way security tools fail.

## Firewall core and quarantine

### C1. Quarantine rejected packets (2026-10-06)
- **Decision:**
  - Rejected packets are stored, bytes and reason, in Valkey streams: up to 10,000 framed entries and 1,000 raw entries per interface.
  - Only admins may view the quarantine and review entries.
  - For authenticity failures, the record shows the MAC that was received, never the one that was expected.
- **Why:** operators need to see why a packet was rejected, and eventually release a packet that was wrongly rejected. Showing the expected MAC would hand out valid MACs.

### C2. FIREWALL_STATUS cannot be forged from the link (2026-10-06)
- **Decision:** the status packet is published from inside COSMOS. Its ID is CCSDS version 7, and the firewall's structural check rejects every received packet whose version isn't 0. LINK_STATUS uses version 6 in the same way.
- **Why:** a packet arriving from the link must never be able to identify as a status packet.

### C3. Traffic counting lives in the core (2026-11-09)
- **Decision:** the core firewall counts every packet: per APID, with CCSDS sequence gaps.
- **Instead of:** counting in the SDLS plugin only.
- **Why:** the firewall already sees every packet, on every interface, with or without SDLS.

### C4. Extensions describe their own panels and actions (2026-11-09)
- **Decision:** extension plugins declare `panels` and `actions` as data. The core checks them when rules load and fails closed. The page draws them without knowing the extension.
- **Why:** the core page needs no code change for each new extension.

### C5. The quarantine review tool is admin-only, and the COSMOS server decides (2026-11-16)
- **Decision:**
  - A plugin microservice, `EAGLEGATE_QUARANTINE`, routed at `/eaglegate-quarantine`, reads the quarantine for the page's Quarantine tab and stores review states.
  - On every request it forwards the caller's own COSMOS token to `GET /openc3-api/secrets`. That endpoint is admin-only, lists secret names (never values) and changes nothing. COSMOS answers 200 for admins, and 401 or 403 otherwise; the microservice passes 401 and 403 back. A yes is cached for 30 s per token (keyed by its sha256). Tokens are never logged.
  - The user name in the audit entry comes from the Enterprise token, read only after COSMOS accepted it. In Core it is empty, and the name the page sends is kept as "requested_by".
- **Instead of:**
  - writing the entries to the config bucket: `download_file` needs only the `system` permission, so every operator could read them;
  - `interface_details`: readable by everyone with `system`;
  - COSMOS's admin Redis console (`POST /openc3-api/redis/exec`): admin-only, but it writes every result, packet bytes included, to the COSMOS log, which operators can read;
  - an admin check in plugin code: Python `authorize()` is a no-op (R2).
- **Why:** C1 says only admins may view the quarantine, and R2 says the COSMOS server, not plugin code, decides who is an admin.
- **Known limits:**
  - In COSMOS Core every logged-in user is an admin (R5).
  - `ROUTE_PREFIX` must be unique across scopes, so install the core plugin in one scope.
  - The counts and last reason in `FIREWALL_STATUS` and the Link status tab stay visible to operators, as before. They hold no packet bytes.

### C6. Release sends the packet on without re-checking the rules (2026-11-16)
- **Decision:**
  - `RELEASE <request sha256>` is an admin request, like `RESTORE_TRUST`. The page uploads `requests/release.json` (only admins can), naming the entry id and the sha256 of the bytes the admin saw.
  - The firewall then:
    - releases only entries of the framed stream (RULE, DEFAULT, ERROR), and only whole, untruncated ones;
    - checks the bytes against both the stored sha256 and the requested one;
    - claims the entry with HSETNX in `QUARANTINE_RELEASED__<iface>` before delivering it, so it is released at most once. A failed delivery removes the claim.
  - The packet is identified against the interface's telemetry targets and written to COSMOS's telemetry stream, tagged `extra.eaglegate_released = <entry id>`. A packet COSMOS doesn't recognise is refused.
  - Every release, and every refusal, goes to the audit stream. `FIREWALL_STATUS` gains `RELEASED`.
- **Instead of:** re-checking the packet against the current rules. Sequence and rate rules would always reject an old packet, so a re-check could only cover the content rules.
- **Why:** the project owner's choice (2026-11-16). A release is an explicit admin override, made with a reason and audited. If the rule was wrong, it should be fixed on the Rules tab as well.

### C7. Quarantined data is shown as untrusted text (2026-11-16)
- **Decision:**
  - The microservice sends packet bytes only as hex.
  - Every text field is made printable, because some of it comes from the packet (text-rule details, link values):
    - control, format and invisible characters (C0/C1 controls, bidi overrides, zero-width, line separators) become visible escapes such as `\x1b` or `\u202e`;
    - bad UTF-8 becomes U+FFFD;
    - long text is cut.
  - Responses are JSON with `nosniff`, `no-store` and `default-src 'none'`. Errors never include internal details.
  - The page escapes the text again, renders it only with Vue's `{{ }}` (never `v-html`), and shows only printable ASCII as characters in the hex dump.
  - Filters, notes and ids are checked on both sides, with full-string matches. (A regex `$` also matches before a trailing newline. The same fix was made to the admin-request nonce check.)
- **Why:** a quarantined packet is hostile by assumption. It must not be able to inject markup, terminal escapes or misleading text (Trojan Source-style bidi) into the reviewer's screen.

### C8. Review states (2026-11-16)
- **Decision:**
  - Review states are `new` (cleared), `reviewed`, `false_positive`, `threat` and `dismissed`, with a note of up to 256 characters.
  - They are stored in the hash `QUARANTINE_REVIEW__<iface>`, keyed `{stream}:{entry id}`. The raw and framed streams can produce the same id, which is why the stream is part of the key.
  - `released` is shown from the RELEASED hash and set only by the firewall.
  - Each change writes one audit entry.
  - Reviews of entries the capped streams have dropped are pruned once the hash passes 25,000 fields.
  - The list shows the most recent N entries, where N (1–1000, default 50) is set and remembered per browser, and filters by stream, stage, rule, APID, review state and text. One request scans at most 10,000 entries (the framed stream's cap); "Load older" continues from there.
- **Why:** the admin needs to triage rejections and leave a record of the call, without writing to the streams themselves.

### C9. The last 10 rejections are operator-visible telemetry (2026-11-16)
- **Decision:**
  - A new telemetry packet, `FIREWALL_RECENT`, carries the 10 most recent rejections: time, stage, rule, APID, TLM/CMD, the COSMOS packet name when recognised, sequence count, length, layer and link values, a reason cut to about 160 characters, and the quarantine entry id. It never carries packet bytes.
  - Its text is cleaned by the C7 rules before it is published.
  - Anyone who can view the target's telemetry can see it.
- **Why:** the project owner accepted it (2026-11-16). The Telemetry Viewer is an operator tool. This widens C1 and C5 only from the last reason to the last 10. Bytes, review states and release stay admin-only.

### C10. The recent-rejections widget lives in the core plugin (2026-11-16)
- **Decision:**
  - The `FIREWALLREJECTIONS` Telemetry Viewer widget is built in `openc3-cosmos-eaglegate` with a second vite config, next to the tool page.
  - It adds no new npm packages: it uses inline styles and Vuetify classes, without `vite-plugin-style-inject`.
- **Instead of:** a separate widget plugin.
- **Why:** the project owner's choice, to keep the layout simple. COSMOS's custom-widget guide warns that a plugin holding a tool and a widget "may run into build issues". If that happens, record the fix here.
- **As built:**
  - A second vite config, `vite-FirewallrejectionsWidget.config.js` (`publicDir: false`), builds one 7 KB UMD file. Vue is its only import.
  - The widget doesn't use the `@openc3/vue-common` Widget mixin. It declares the props the screen passes (`parameters`, `screenValues` and so on) and emits `addItem`/`deleteItem` itself. Importing the mixin would have bundled a large part of vue-common.
  - `pnpm build` runs both builds; no build problems so far.
  - A row links to `/tools/eaglegate?tab=quarantine&interface=&stream=&entry=`. The page checks each value and opens that entry, and the review service still decides who may see it.

### C11. Spike warnings use COSMOS's own alert system (2026-11-16)
- **Decision:**
  - The firewall judges rejections in windows (`eaglegate_spike.py`). It publishes the result as `FIREWALL_STATUS SPIKE_STATE`, whose `STATE` colours (NORMAL GREEN, ELEVATED YELLOW, SPIKE RED) put it in COSMOS's limits system. COSMOS then:
    - turns YELLOW into a notification in every tool's bell menu, and RED into an alert toast that stays until someone acknowledges it (the decom microservice's limits callback);
    - shows the state in the Limits Monitor and on screens, and records limits events;
    - can run a `LIMITS_RESPONSE`, or, in Enterprise, an Autonomic trigger.
  - Alongside it, `REJECT_RATE`, `REJECT_BASELINE`, `SPIKE_REASON`, `SPIKE_TOP_RULE` and `SPIKE_SINCE`.
  - When the state changes, the firewall logs one `notification` carrying the reason, and writes a `SPIKE` entry to the audit stream. It never logs its own `alert`: the RED state already raises one, and two toasts per spike would teach people to dismiss them.
  - An example `LIMITS_RESPONSE` (`eaglegate_spike_limits_response.py`) is shipped, commented out under `SPIKE_STATE`, for anyone who wants a spike to act.
  - **The detector** (standard methods only, Python standard library):
    - an EWMA baseline (α = 0.05, floor 0.5 per window);
    - a Poisson tail test, because normal counts are too small for a z-score;
    - an absolute ceiling;
    - a rejected-fraction test once a window has at least 10 packets;
    - a security-failure count (authenticity and sequence rules, and the SDLS `sdls` layer);
    - a tabular CUSUM (k = 0.5, h = 5) for slow rises. It adds up only windows the other tests call normal, and restarts when they fire.
  - **Protections:**
    - windows without traffic change nothing (gaps between passes);
    - the baseline doesn't learn while the state is raised, and the ceiling always applies (against baseline poisoning);
    - hysteresis: the state rises at once and falls after `spike_clear_windows` calm windows;
    - new rules restart the baseline at the strict floor, and the reason mentions the change for 30 windows.
  - Every threshold is an admin setting in the rules file's `settings` (`spike_*`), with a default, on the page's Settings tab (principle P1; C18).
  - A daemon ticker thread closes windows and publishes once a second, so a spike can clear while the link is silent. It shares a lock with the read thread for publishing.
- **Instead of:**
  - a separate alerting service or email sender: new code and dependencies, which P2 says to avoid;
  - logging alerts directly: no Limits Monitor, Autonomic or `LIMITS_RESPONSE` hooks.
- **Why:** the project owner asked for the warning to fit COSMOS's existing alert frameworks (2026-11-16).
- **Known limits:**
  - Toasts need a COSMOS page to be open. Unattended reactions need `LIMITS_RESPONSE` or Enterprise Autonomic.
  - Operators with `system_set` can disable limits on the item. The notification and the audit entry are still written.
  - Bytes discarded from an already untrusted connection don't count as rejections; `CONNECTION_UNTRUSTED` is RED on its own already.
  - If rejections stay high for good (for example a rule that is too strict), the state stays raised until the cause is fixed or the settings are changed. This is by design.

### C12. Monitor mode, for a whole rule set or one rule (2026-11-16)
- **Decision:**
  - The setting `enforcement` is `enforce` (default) or `monitor`. In monitor, every packet the rules would deny is delivered.
  - A DENY rule may have `"monitor": true`. When it fires, its denial is only recorded, and the rules below it decide the packet.
  - Every would-be denial is:
    - quarantined in the framed stream with `monitor: true`, never releasable (the packet was delivered);
    - logged at INFO, and reasoned "WOULD DENY (monitor) by …";
    - counted as `MONITORED`, and counted by the spike detector.
  - `FIREWALL_STATUS ENFORCEMENT` is ENFORCE (GREEN) or MONITOR (YELLOW), so switching a whole set to monitor raises a COSMOS notification. `MONITOR_RULES` counts monitored rules. The page shows a banner, and the apply dialog warns.
  - Monitor shows exactly what enforce would do:
    - a would-be denial never teaches a stateful rule (sequence, rate), just as an enforced denial doesn't;
    - in monitor mode, a first packet that would be denied doesn't mark the connection untrusted.
  - **Unchanged:** the hardcoded structural check, the built-in deny-all set (used when no rules load), and an extension's own checks (SDLS has its own monitor mode).
- **Why:** without it, every new rule set goes straight to blocking, and one wrong rule drops live telemetry. This is the standard way to roll out firewall rules safely.

### C13. Every rules change is in the audit stream (2026-11-16)
- **Decision:**
  - The firewall writes an audit entry when:
    - `RELOAD_RULES` applies, re-applies or refuses a rule set;
    - a different rule set is loaded on connect (`LOAD_RULES`, including the first load at start-up);
    - a load fails. That entry is written once per distinct error, not on every reconnect attempt.
  - **Each entry holds:**
    - the old and new version and sha256, the source, and the enforcement mode;
    - whether the set is signed, and any persist error;
    - a summary of what changed (`eaglegate_rules_audit.py`): rules added, removed, changed, disabled, enabled or newly monitored; reordering; the default action; settings; extension sections.
  - **The change reason:** the EagleGate page requires one when applying. It sends `requests/reload_rules.json`, an admin request (C5 pattern) bound to the pending file's sha256, as a third `RELOAD_RULES` argument. A request for a different file, or one that is used, expired or tampered with, refuses the apply. The apply procedure sends no request and is audited without a reason.
- **Why:** a firewall's audit trail must cover changes to its policy, not only the actions around it. This narrows R5.4: the reason and the "requested by" name the page reports are recorded, and COSMOS's own log still has the authenticated user of the upload.

### C14. Retention is an admin setting; admins can export (2026-11-16)
- **Decision:**
  - **Retention settings in the rules file** (defaults are the old constants):
    - `quarantine_max_entries` (10000; 100–100000)
    - `quarantine_raw_max_entries` (1000)
    - `quarantine_raw_capture_bytes` (4096; 256–65536)
    - `quarantine_max_age_days` (0 = no age limit; trimmed with `XTRIM MINID ~` at most once a minute)
    - `audit_max_entries` (10000; 1000–1000000; the audit log is never trimmed by age)
  - The review microservice no longer caps the audit stream itself; only the firewall, which knows the setting, trims it.
  - **Export:** `GET /eaglegate-quarantine/export` (admins only, like C5) downloads up to 10000 entries that match the current filters, as:
    - JSON (every field, bytes as hex, metadata naming the exporter, filters and audit id, and `complete`), or
    - classic pcap (link type USER0 = 147; Wireshark can map it to its `ccsds` dissector). Truncated raw entries keep their original length.
  - Every export writes an `EXPORT` audit entry: who, format, count and filters.
- **Why:** principle P1 (a default plus an admin setting instead of constants), and incident response needs the evidence outside COSMOS, with a record of who took it.

### C15. An admin-only audit log viewer (2026-11-16)
- **Decision:**
  - The review microservice serves `GET /eaglegate-quarantine/audit`: the audit stream, newest first, filtered by action, outcome and text, with paging. It also serves `/audit/export`: up to 10000 entries as JSON, itself recorded as an `EXPORT` entry.
  - **Every entry:**
    - its common fields (time, action, ok, detail, reason, requested by, the authenticated user), cleaned (C7);
    - its other fields, with JSON ones such as rule `changes` parsed.
  - The EagleGate page's **Audit log** tab shows it: action chips, who, reason, an expandable view of every field, and Export.
  - Admins only, decided by the COSMOS server (C5).
- **Why:** after C12–C14 the audit stream holds rule changes, releases, reviews, exports, spikes and key reloads. The page showed only the last 20 admin actions, kept in memory and lost on restart.

### C16. Rules signing is on by default, and is a deployment setting (2026-12-01; default reversed by C17)
- **Decision:**
  - Signing is on unless the plugin variable `rules_signing` is `off` (default `on`, in both plugins). `plugin.txt` passes it as `ENV EAGLEGATE_RULES_SIGNING`, and exposes the secret `EAGLEGATE_RULES_KEY` only when it isn't `off`.
  - With signing on and no usable key, the firewall **fails closed**: it loads and applies nothing, and says why (`rules_signing.error`, the page, `rules_error`). A value other than `on` or `off` also fails closed.
  - The EagleGate page **shows** signing in a read-only **Security settings** card (on the Settings tab since C18) (mode, key present, running rules signed, plus enforcement, untrust behaviour, spike warning and retention). It has **no control to change it**, and the rules file has no setting for it (the strict parser refuses one).
- **Why:**
  - Safe by default: a rules file changed directly in the bucket is refused without anyone having to remember to turn signing on.
  - Turning it off is a deployment decision made by whoever installs the plugin in the Admin Console, not something an operator or a rules change can do during the day.
  - Admins can see the state at a glance, which was the missing "deployment health" piece.
- **Instead of:**
  - A toggle on the page: anyone able to apply rules could switch the protection off.
  - A setting in the rules file: the file is the thing being protected.
  - Silent fallback to unsigned rules when the key is missing: that is exactly the downgrade signing exists to stop.
- **Consequences:**
  - **First install:** create the secret `EAGLEGATE_RULES_KEY` (`openssl rand -hex 32`) before the interface starts, then apply the rules once from the page. Until then the firewall denies everything. Labs that don't want this set `rules_signing` to `off`.
  - Changing the mode means upgrading the plugin (the variable is read at interface start). A key set while the mode is `off` is ignored.
  - Not yet run in a live COSMOS: how COSMOS treats a `SECRET ENV` whose secret doesn't exist yet is unverified. The firewall reports a missing key either way.

### C17. Rules signing is off by default again (2026-12-02; reverses C16's default; superseded by C19)
- **Decision:** the plugin variable `rules_signing` defaults to `off` in both plugins, and an unset `EAGLEGATE_RULES_SIGNING` also means off. Everything else from C16 stays: signing is a deployment setting (only the plugin variable changes it, not the page or the rules file); with `on` and no usable key it fails closed; the read-only **Security settings** card shows the state and, when off, how to turn it on.
- **Why:** on by default made a fresh install deny everything until an admin had created a secret and applied the rules, which got in the way of first installs and labs. Turning it on stays a deliberate step for deployments that need it.
- **Consequences:** R5 gap 5 ("signing is off by default") is open again. The Security settings card shows signing as a yellow warning while it is off, so the choice stays visible.

### C18. Settings get their own tab on the EagleGate page (2026-12-02)
- **Decision:** the page has a **Settings** tab next to **Rules**. It holds the default deny switch (the file's `default_action`), enforcement, the first-packet rule (`untrust_on_first_packet_reject`), the spike warning and retention, grouped into cards, plus the read-only Security settings card. The Rules tab keeps the rules list, description and extension sections (e.g. SDLS `link`).
- **Only the front end changed.** Settings are still stored in the same rules file and applied through the same review, change reason, upload and `RELOAD_RULES`, so each change is versioned, signed when signing is on, and written to the audit log (`changes.default_action`, `changes.settings`). Both tabs edit the same draft: unsaved edits on either tab are applied together, and both show the same "unsaved changes" state and errors.
- **Why:** better usability. Rules and the few switches that govern the whole firewall were mixed in one long card.
- **Instead of:** a separate settings file or command: it would need its own apply, signing and audit path, and could get out of step with the rules.
- **Groups** come from `src/tools/eaglegate/settingsLayout.js`. A setting it doesn't know goes to "Other settings", so nothing is hidden.

### C19. Rules signing modes: auto (default), manual, off (2026-12-03; replaces C17's default)
- **Decision:** the plugin variable `rules_signing` takes `auto` (default, also when unset), `manual` or `off`. `on`, the C16/C17 name, means `manual`.
  - **auto:** the firewall generates a random 32-byte key (Python `secrets`) the first time it needs one and keeps it in the Valkey hash `{scope}__EAGLEGATE__RULES_SIGNING__{target}` (created with HSETNX, so processes starting together share one key). On that first use (**bootstrap**) it loads the active rules without a signature check (or the plugin original when there are none), signs and saves them, marks the key `bootstrapped`, and writes a `SIGNING_BOOTSTRAP` audit entry. After that, unsigned or wrongly signed files are refused as in manual mode. Valkey unavailable: fail closed, with the reason shown.
  - **manual:** the key comes from outside EagleGate, in the COSMOS secret `EAGLEGATE_RULES_KEY` (exposed only in this mode). This is where an external key management system supplies the key today.
  - **off:** no signing.
  - Unchanged from C16: a deployment setting, read-only on the page, not settable in the rules file; HMAC-SHA256 over a domain label, the bucket key and the file.
- **Why:**
  - The project owner asked for signing that needs no user input, running by default, plus a manual mode for more robust external key management (2026-12-03).
  - C16's manual-only default made a fresh install deny everything until a secret existed. Live testing hit exactly that: COSMOS keeps a plugin variable's previous value on upgrade, so an install made with `on` stayed `on` after C17.
  - Valkey and the bucket have separate credentials in COSMOS, so a key in Valkey still catches a change made with the bucket's credentials.
- **Instead of:**
  - Key in the bucket next to the rules: the same attacker would read it.
  - Key on the operator container's filesystem: lost whenever the container is recreated, which would bootstrap again on every upgrade.
- **Consequences and limits:**
  - auto does not protect against anyone who can read Valkey, or root on the host. Use manual with a key kept outside COSMOS for that.
  - Each bootstrap trusts whatever rules the bucket holds at that moment, once. It is visible in the audit log and the Security settings card (key creation time).
  - Losing the Valkey hash (Valkey wiped) causes a new bootstrap; deleting it is also how to rotate an auto key.
- **Open (then):** direct integration with an external key management system; built as C20.

### C20. External key services for rules signing: Vault/OpenBao Transit, AWS KMS, Google Cloud KMS (2026-12-03)
- **Decision:** three more `rules_signing` modes, in which an external service computes and checks the HMAC-SHA256, so the key never enters COSMOS (`lib/eaglegate_rules_kms.py`):
  - `vault`: HashiCorp Vault or OpenBao, Transit engine (`hmac` and `verify` with `sha2-256`). HTTPS with the standard library; token in the COSMOS secret `EAGLEGATE_VAULT_TOKEN`; optional namespace and private CA. `http://` only with an explicit lab switch.
  - `aws-kms`: an AWS KMS HMAC key (`HMAC_256`), `GenerateMac`/`VerifyMac` with `HMAC_SHA_256`, through `boto3` (already a dependency of COSMOS's `openc3` package; no new package). Credentials from boto3's chain (IAM role, or `AWS_*` secrets).
  - `gcp-kms`: a Google Cloud KMS MAC key (`HMAC_SHA256`), `macSign`/`macVerify` over REST with the standard library; access token from the GCP metadata server (VM, GKE workload identity) or `EAGLEGATE_GCP_ACCESS_TOKEN`. Only versions of the configured key are accepted from a stored signature.
- **What is MACed (project owner's choice, 2026-12-03):** `"eaglegate-rules-active-kms-v1" \0 bucket key path \0 SHA-256(file)`, not the whole file, because AWS `GenerateMac` takes at most 4096 bytes. One format for all three services. It relies on SHA-256's collision resistance, as signatures do. The domain label differs from the local modes', so signatures never cross between schemes; stored signatures carry a service prefix (`vault:v<N>:`, `aws-kms:`, `gcp-kms:<version>:`) and a foreign one is refused without calling the service.
- **When the service is unreachable (project owner's choice): fail closed.** While running, the firewall keeps the rules it already verified (an unchanged file and signature are not re-checked on reconnect, so a reconnect loop doesn't call the service every 10 s) and refuses new applies; on a fresh start it denies everything until the service answers, with the reason shown.
- **Setup is like manual:** set the variables, then apply the rules once from the page to create the first signed file.
- **Why these three:** the project owner asked for options #1 (Vault/OpenBao) and #2 (cloud KMS) of the 2026-12-03 assessment. Vault/OpenBao suits on-premises and air-gapped ground systems; AWS (incl. GovCloud) and GCP suit cloud-hosted ground systems. Azure Key Vault has no HMAC operation in its standard tier, and PKCS#11 HSMs would need vendor libraries in the COSMOS container (left for later).
- **Limits:** EagleGate doesn't renew Vault tokens (use a long-lived or externally renewed periodic token with a policy limited to `hmac` and `verify` on one key); not tested against real services yet (stand-ins in the tests).

### C21. Flood protection for the quarantine: budgets, a critical stream, optional dedup (2026-12-09)
- **Problem:** every rejected packet cost a log line, a Valkey `XADD` and a recent-list update, with no limit, so a cheap packet flood became a Valkey and log flood. The quarantine is a count-capped stream, so roughly 10,000 junk denials pushed out a real attack packet stored just before them, and `LAST_REASON` and the widget were overwritten.
- **Decision** (the project owner chose items 1, 2 and an operator toggle for 4 from the 2026-12-09 assessment; `lib/eaglegate_budget.py`):
  1. **Budgets.** Rejections are grouped by (stream, stage, rule, APID or layer). Each group stores `quarantine_budget_per_window` entries in full (default 20) per `quarantine_budget_window_seconds` (default 60). The rest are only counted. When the window ends, one **summary entry** records how many were not stored, when, and the commonest payload hashes. Logging follows the same budget, plus one summary line. `0` turns the budget off. Groups are bounded in memory (4,096, then one overflow group).
  2. **Critical stream** (`…QUARANTINE_CRITICAL__<iface>`, cap `quarantine_critical_max_entries`, default 10,000): authenticity, sequence (replay) and text (injection) rules, the SDLS layer's rejections, and any DENY rule with `"severity": "critical"`. A flood of ordinary denials can't evict them, and flooding a critical rule is itself limited by its own budget. Critical entries aren't releasable: they are evidence, and a wrong rule should be fixed instead.
  3. **Deduplication** (`quarantine_dedup`, **off by default**, an operator setting on the Settings tab): an identical packet (same group, same SHA-256) is stored once per window; repeats are counted and listed in the summary.
- **Unchanged:** every packet is still judged, counted (`REJECTED` and the rest) and fed to the spike warning. Only what is stored and logged is limited. New `FIREWALL_STATUS` items: `SUPPRESSED`, `DUPLICATES`, `CRITICAL_STORED` (both plugins). The review tool lists the critical stream and shows summaries; pcap exports skip summaries, which hold no packet.
- **Why per group:** a global limit would let the attacker's junk use up the budget the real attack needs. Per group, junk only uses up its own rule's budget.
- **Limits:** volumetric DDoS (bandwidth, sockets) is still out of scope and belongs at the network edge (allowlist the ground station on the SDLS UDP port). Within one window, an attacker who trips the same rule and APID as a real attack first can use up that group's budget. The real attack is then still counted, and its payload hash may appear in the summary, but its bytes aren't stored. Critical rules each have their own budget, so this needs the attacker to forge that exact rejection.

## Rules editor

### R1. Supports Core and Enterprise (2026-10-17)

### R2. The admin gate is COSMOS's storage API (2026-10-17)
- **Decision:**
  - Rules live under `{scope}/eaglegate/{TARGET}/`, which only admins can write.
  - Any admin request is uploaded as a file to that path, and the command that acts on it carries the file's sha256.
- **Instead of:** an admin check in plugin code.
- **Why:**
  - Python `authorize()` is a no-op, even in Enterprise.
  - Non-admins can write `targets_modified`.

### R3. Changes go from pending to active (2026-10-17)
- **Decision:**
  - A change is uploaded as the pending file. `RELOAD_RULES <base sha256> <pending sha256>` then makes it active.
  - Only the firewall writes the active file.
  - The pending file is never loaded at startup.
- **Why:** an admin always reviews the exact bytes that become active, and a concurrent edit can't slip in.

### R4. HMAC signing of applied rules (2026-10-17; see C16, C17, C19, C20)
- **Decision:** with signing on, only a signed active file loads, and a lower version is refused on reconnect. Originally off unless `EAGLEGATE_RULES_KEY` was set; C16 made it on by default and a deployment setting (plugin variable `rules_signing`); C17 set the default back to off; **C19 made `auto` (a key EagleGate keeps in Valkey) the default, with `manual` and `off`**.
- **Why:** it detects someone changing the rules directly in the bucket.

### R5. Known gaps, left for later (2026-10-17)
1. Core has no admin role.
2. A rollback while COSMOS is stopped isn't detected.
3. History copies are unsigned.
4. There is no "who applied this".
5. ~~Signing is off by default.~~ C19: auto signing by default, with no setup.
6. The signing key lives in the interface's environment (manual mode).
7. The auto signing key lives in Valkey (C19), so Valkey readers can forge; use an external key service (C20) for that threat.

## SDLS: phase 1, frame checks without keys

### S1. EagleGate becomes frame-aware (2026-10-17)
- **Decision:** EagleGate checks SDLS transfer frames itself, and gets crypto from CryptoLib.
- **Instead of:**
  - trusting NOS3's standalone CryptoLib process, or
  - COSMOS Enterprise's SDLS engine, which isn't CryptoLib and has no SDLS-EP.
- **Why:** CryptoLib has gaps EagleGate can close:
  - no anti-replay on TM in RC-1.7.5;
  - the SA is picked by SPI with no VC binding;
  - failures are only printed.

### S2. SDLS is a separate, dependent plugin (2026-11-09)
- **Decision:** a separate plugin, `openc3-cosmos-eaglegate-sdls`, which checks the core's firewall API version at runtime.
- **Why:** the core stays MIT-only and free of crypto, export and NOSA concerns.

### S3. Phase 1 lets unverified authenticated frames through by default (2026-11-09)
- **Decision:** `unverified_auth: allow`. Rules can require more.
- **Why:** principle P1.

### S4. A rejected first frame marks the connection untrusted (2026-11-09)
- **Decision:** on by default, with an admin toggle. An admin can restore trust.
- **Why:** NOS3's radio simulator never reconnects, so trust can't come back by reconnecting.

### S5. The flight side keeps its counters across restarts (2026-11-09)
- **Decision:**
  - Flight saves its counters in blocks (CryptoLib `SA_CUSTOM`).
  - The ground keeps its anti-replay state in Valkey.
  - An admin can run RESET_REPLAY when the spacecraft has really lost its counters.

### S6. Use a UDP or TCP client interface, not a TCP server (2026-11-09)
- **Why:** COSMOS gives each TCP server client its own copy of the protocols, which rule changes can't reach.

## SDLS: phase 2, the CryptoLib sidecar (2026-11-15)

### D1. Sidecar: Python with ctypes, plus a thin C shim
- **Decision:**
  - The server is Python, standard library only.
  - It reaches CryptoLib through `shim/eg_cryptolib.c`, which performs no cryptography.
- **Instead of:** a C server, or ctypes mirroring CryptoLib's structs directly.
- **Why:** CryptoLib's structs are packed bitfields that ctypes can't lay out safely; the C compiler lays them out from CryptoLib's own headers.

### D2. Keys come from CryptoLib's internal key ring for now
- **Decision:**
  - The built-in key ring holds CryptoLib's published test keys, the same ones NOS3 flight uses.
  - It is reported, and flagged, as TEST KEYS.
  - Planned next: a `KEY_CUSTOM` loader that reads a docker secret; KMC later. Built: see D12.
- **Why:** the NOS3 lab works today, and nobody can mistake the setup for a production one.

### D3. The sidecar channel is authenticated with HMAC-SHA256
- **Decision:**
  - HMAC-SHA256 from Python's `hmac` module, with a shared channel key: the COSMOS secret `EAGLEGATE_SIDECAR_KEY` on one side and a docker secret on the other.
  - Requests and answers are both MACed.
  - The MAC is bound to:
    - a session made from both sides' nonces;
    - the direction (request or answer);
    - increasing request ids;
    - the frame's SHA-256.
- **Instead of:** trusting the docker network, or mutual TLS.
- **Why:**
  - Authenticating answers stops a fake sidecar from claiming "verified".
  - Authenticating requests stops the sidecar from being used as a decryption oracle by anything else on the network.
  - The construction uses standard primitives, but it is EagleGate's own message format, not a vetted protocol. Mutual TLS (Python `ssl`) is the upgrade path if it needs to be.

### D4. When the sidecar is down, deny by default
- **Decision:** `link.crypto.on_unavailable: deny`, with `unverified` as an option. `unverified` treats frames as if there were no backend.
- **Why:** fail closed by default, with versatility (principle P1).

### D5. Scope is TM only
TC and SDLS-EP are Phase 3.

### D6. Test keys are detected by fingerprint
- **Decision:**
  - The sidecar reports the SHA-256 fingerprint of each key (Python `hashlib`; the key bytes are wiped right after hashing).
  - It compares them with the fingerprints of CryptoLib's internal key ring, computed when the image is built.
  - `link.crypto.test_keys` decides what happens: `warn` (the default, with a red warning) or `deny`.
- **Why:** a test key must be impossible to miss, even after real key loading arrives.

### D7. CryptoLib pinned to upstream v1.5.1
- **Decision:** v1.5.1, commit `5b98c8b2`, verified at build time.
- **Instead of:** NOS3's vendored RC-1.7.5, or v1.5.2.
- **Why:** v1.5.2 was only 11 days old, and the rule is at least two weeks old (principle P2).
- **Note:** CryptoLib is built with upstream's own flags (`-O0 -g -Werror`): with `-O2` its `-Werror` fails on a false-positive warning.

### D8. Anti-replay stays in EagleGate; every sidecar check is pure
- **Decision:** the sidecar sets `TM_IGNORE_ANTI_REPLAY_TRUE`, so CryptoLib saves no IV/ARSN state. A test checks that the same frame verifies twice.
- **Why:** a rejected frame must never move state.

### D9. "Verified" only counts when the mask covers the data
- **Decision:**
  - The sidecar reports what each SA's authentication bit mask covers.
  - An `auth` frame whose mask leaves out the data field is passed on as `auth_unverified`, never `auth`.
  - The anti-replay counter counts as authenticated only when the mask covers it.
- **Why:** finding F1 below.

### D10. The sidecar lives in its own folder
- **Decision:** `eaglegate-sdls-sidecar/`, next to the plugins.
- **Instead of:** inside the SDLS plugin.
- **Why:**
  - It is a separate Docker image, not a COSMOS plugin.
  - It holds the keys and the C code.
  - It is under CryptoLib's NOSA licence.
  - It has its own toolchain and SBOM entries.
- **Note:** the Dockerfile copies the wire-protocol module from the SDLS plugin, so the two ends share one definition. Moving it inside the plugin folder would also work, because the gem only packages `targets/`, `lib/` and so on. Superseded by D11.

### D11. The sidecar moves into the SDLS plugin folder (2026-11-15; supersedes D10)
- **Decision:** the sources move to `openc3-cosmos-eaglegate-sdls/sidecar/`, and the Python package is renamed `eaglegate_sidecar` so the path doesn't read `sidecar/sidecar`.
- **Why:** the project owner wants an understandable layout. Only the SDLS plugin talks to the sidecar, and COSMOS never touches it directly.
- **What stays the same:**
  - It is still a separate Docker image, still not part of the gem. The gemspec packages only `targets/` and similar folders, and `eagle.sh` removes `sidecar/` from the plugin's copy in `cosmos/`.
  - Isolation, licensing and toolchain (D10) are unchanged.
  - The container and host name are still `eaglegate-sdls-sidecar`.
- **Build:** the image's build context is the plugin folder. `sidecar/Dockerfile.dockerignore` lets in only what the image needs, and never `secrets/`.

### D12. Real keys through CryptoLib's custom key interface (2026-11-16)
The project owner's answers (2026-11-16): a Docker secret JSON file, key states honoured, start and report, hot reload.
- **Decision:**
  - **Sidecar key source:** `key_source` `internal` (CryptoLib's test ring, the default) or `custom`.
  - **What `custom` is:** CryptoLib's own extension point, `-DKEY_CUSTOM=ON` with `KEY_CUSTOM_PATH=shim/key_custom`, chosen at run time with `KEY_TYPE_CUSTOM`. It is a key ring only: the same `crypto_key_t` array CryptoLib's internal interface uses, but starting empty. CryptoLib does every cryptographic operation, and itself refuses keys that aren't `KEY_ACTIVE`.
  - **Key source:** one Docker secret, `{"keys": [{"id", "hex", "state"}]}`, mounted as a read-only folder. A file bind mount would keep a replaced file's old content and defeat a reload.
  - **States:** preactive, active, deactivated, destroyed and corrupted are passed to CryptoLib as they are, so a next key can be staged.
  - **Start and report:** the sidecar loads every valid entry and reports problems in its log, `info` and the Keys and Crypto backend panels, never with key bytes:
    - skipped entries;
    - an SA's key missing or not active;
    - a length other than CryptoLib's own `Crypto_Get_ECS/ACS_Algo_Keylen` for the SA's suite;
    - a CryptoLib test key (D6 fingerprints).

    An unreadable file starts it with no keys, so frames fail and EagleGate follows `on_unavailable`.
  - **Hot reload:** the wire protocol gains `reload_keys`, authenticated like every request (D3). EagleGate sends it only for the admin action `RELOAD_KEYS`: an admin request on the Crypto backend panel, written to the audit log. The plugin sends it on a session of its own, so the read thread's connection is untouched, then re-reads `info`.
    - The sidecar replaces the whole ring under the engine lock: never a half-loaded ring.
    - A file that cannot be read at all leaves the current keys; bad entries are skipped and reported.
    - New fingerprints mean new key epochs, and so new anti-replay baselines.
  - **Wiping:** key bytearrays in Python are wiped after loading, and CryptoLib's ring with `explicit_bzero` on reload and shutdown. Python's JSON string can't be wiped; the secret file is the long-lived copy.
- **Instead of:**
  - one file per key;
  - all keys always active;
  - refusing to start on bad keys;
  - rotation by restart only.

  These were the alternatives offered for each choice.
- **Why:** real SDLS keys are needed for v1, kept within principle P3: CryptoLib's own interface, no new cryptography.
- **Known limits:**
  - Anyone holding the sidecar channel key can trigger a reload. That key is a COSMOS secret, and the reload only re-reads the secret file.
  - Keys sit in plaintext inside the Docker secret, protected by the mount and file permissions. KMC, or an HSM, is the upgrade path.

### Key-management items adopted (2026-11-15)

| # | Item | How |
|---|---|---|
| 1 | Key epochs | The sidecar reports `ekid`/`akid` and fingerprints. Anti-replay counters belong to the key they were counted under, so a new key starts a new baseline. Optional `ekid`/`akid` in the rules must match the sidecar, or that SA's frames are refused |
| 2 | Rekey warnings | Warn when the counter passes `rekey_warn_percent` of its range (default 90), when `not_after` has passed, or when `max_frames` is reached. These are warnings, never rejections |
| 3 | Counter reuse | A verified frame repeating an accepted counter under the same key, with different content, is a key holder reusing an IV or sequence number. It is rejected and counted as `COUNTER_REUSE` |
| 7 | Test keys | See D6 |

Deferred:
- 4: SA state (operational, keyed, expired) in the rules.
- 5: gating SDLS-EP commands on the uplink (Phase 3).
- 6: rotating EagleGate's own HMAC keys. The wire protocol already carries a key id, which makes this possible later.

### Findings (2026-11-15)

**F1. NOS3's SPI 7 MAC covers nothing.**
- What was found:
  - For authentication-only SAs, CryptoLib MACs only (frame AND mask).
  - NOS3 sets `abm_len` 1786 but never sets the mask, so the mask is all zeros and the MAC is the same for every frame.
- Shown by:
  - `test_finding_nos3_zero_mask_mac_covers_nothing` in the sidecar's test image;
  - the end-to-end run, where tampered frames still "verified".
- Fix (on the spacecraft): set the SA's mask over the header and data; `"abm": "ones"` in the sidecar configuration.
- Until then, EagleGate treats SPI 7 frames as `auth_unverified` (D9).

**F2. CryptoLib 1.5.1 writes a file at start-up, and crashes if it can't.**
- What happens: `Crypto_Init` writes `sa_save_file.bin` into the working directory even with `SA_FILE` off (`sa_populate` calls `sa_perform_save`). If the write fails, it calls `fclose(NULL)` and crashes.
- Workaround:
  - the sidecar runs in a scratch tmpfs;
  - the engine checks that its working directory is writable before calling `Crypto_Init`.
- Report it upstream.

**F3. CryptoLib 1.5.1's TM apply step overflows the frame buffer.**
- What happens: `Crypto_TM_ApplySecurity` (the flight side) writes the full HMAC output (32 bytes for SHA-256) into a 16-byte MAC field. With the MAC at the end of the frame, that is 16 bytes past the buffer. valgrind confirms it.
- The sidecar never calls apply. Its tests give apply some slack.
- Report it upstream.

**F4. An `auth` SA with an AEAD cipher suite is never checked.**
- What happens: CryptoLib 1.5.1 doesn't check the frames at all; `Crypto_TM_Do_Decrypt_AEAD` has no branch for authentication only.
- The sidecar's configuration refuses that combination.

**F5. NOS3's SPI 6 is encryption only (GCM without a tag).**
- Tampered frames still decrypt.
- EagleGate labels these frames `enc`, which packet rules can deny.
