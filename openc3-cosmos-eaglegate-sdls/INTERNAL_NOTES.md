# SDLS internal notes (to be completed later)

Open points from the question "does EagleGate's SDLS support allow end-to-end encryption, satellite to COSMOS?" (2026-11-18). Status: **downlink only, with the sidecar.** Decisions belong in `../DECISIONS.md` once made.

## What works today (telemetry, satellite to COSMOS)
- The satellite protects TM frames with SDLS (authentication, encryption or both). The ground station relays them unchanged.
- With `crypto.backend: "sidecar"`, NASA CryptoLib (in `eaglegate-sdls-sidecar`) verifies and decrypts. EagleGate does no cryptography of its own (P3).
- Plaintext packets appear only inside the COSMOS host, after the sidecar and the firewall rules. Keys stay in the sidecar; EagleGate sees key ids and fingerprints only.
- Anti-replay in EagleGate, per SPI and key epoch. Real keys with `key_source: custom` (Docker secret) and hot reload (D12).

## To do / open
1. **Uplink (commands) is not covered.** No TC side, so no COSMOS-to-satellite protection and no true two-way end-to-end link. Command (uplink) filtering is not implemented either. Decide scope: TC apply-security in the sidecar, or state "telemetry only" for v1.
2. **Without the sidecar** (`backend: none`, the default): encrypted frames are denied (or dropped with `encrypted_without_backend: drop`); MACs are not verified (`auth_unverified`). Consider whether the default should change, or the deployment should warn.
3. **Missing SDLS parts:** no AOS or USLP frames; no SDLS-EP (key management over the link); no KMC or HSM key backend (keys are plaintext in the Docker secret file).
4. **Spacecraft must match exactly:** SA configuration (lengths, key ids, authentication mask `abm`). NOS3 SPI 7 has an all-zero mask, so its MAC covers nothing (finding F1); EagleGate treats it as `auth_unverified`. Fix on the spacecraft and set `"abm": "ones"`.
5. **Not validated live:** tested against the real CryptoLib in the sidecar image, but not end to end in a running COSMOS with NOS3 or real frames. Check the clear SA's IV field on real frames and the plugin install with `MAP_TLM_TARGET ... DISABLED`.
6. **Mission-level claim:** "end-to-end encrypted" for the whole mission needs the uplink and the spacecraft-side key management covered separately. For the downlink alone, with the sidecar and real keys, it applies.
