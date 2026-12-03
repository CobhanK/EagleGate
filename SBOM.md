# EagleGate software bill of materials

Third-party dependencies of both plugins, with the versions in use. Update this file whenever a dependency is added, removed or upgraded.
- **Exact JS versions:** `openc3-cosmos-eaglegate/pnpm-lock.yaml`.
- **Python test environment:** `.venv`.

**Policy:** add a package only when writing the code ourselves would be clearly worse. Every package, including its transitive dependencies, adds supply chain attack surface. Prefer the standard library, the browser, and what COSMOS already provides.

Last updated: 2026-12-03

## openc3-cosmos-eaglegate (core plugin)

### Python: runtime (inside COSMOS)

| Package | Version | Why |
|---|---|---|
| openc3 | 7.4.1 (pinned in requirements.txt) | COSMOS Python API: protocols, Store, Bucket, Logger. Provided by the COSMOS containers |

The firewall itself uses only the Python standard library, with one exception: rules signing with `rules_signing` = `aws-kms` (decision C20) calls AWS KMS through **boto3**, which COSMOS's `openc3` package already depends on (`boto3>=1.36.13,<2.0.0` in openc3 7.4.1), so it adds no package. The `vault` and `gcp-kms` modes use `urllib` and `ssl` from the standard library; `auto` and `manual` use `hmac`, `hashlib` and `secrets`.

The quarantine review microservice (`microservices/EAGLEGATE_QUARANTINE/`, added 2026-11-16) adds no packages either:
- its HTTP server is `http.server`, and it asks COSMOS through `urllib.request`;
- its only other imports are `json`, `hashlib`, `base64` and `re`;
- it reaches Valkey through openc3's `Store`, which the operator container already provides.

The page's Quarantine tab adds no npm packages. Its exports (JSON and pcap, added 2026-11-16) are written by the microservice with `json` and `struct`. The page downloads them with the browser's own `Blob` and `URL` APIs.

The spike warning (`eaglegate_spike.py`, added 2026-11-16) uses only the standard library: its Poisson tail uses `math.lgamma` and `math.exp`, with no scipy.

The `FIREWALLREJECTIONS` widget is built with the vite and `@vitejs/plugin-vue` already listed. It deliberately leaves out `vite-plugin-style-inject`, which COSMOS's widget generator would add, by using inline styles. It also doesn't import `@openc3/vue-common`. The built file imports only `vue`, which the page provides.

### Python: development only (tests and lint)

| Package | Version | Why |
|---|---|---|
| pytest | 9.1.1 (unpinned in requirements-dev.txt) | Test runner |
| hypothesis | 6.168.3 (unpinned in requirements-dev.txt) | Property tests |
| ruff | 0.17.4 (installed in .venv, not listed in requirements-dev.txt) | Lint |

### JavaScript: tool page runtime (bundled into tools/eaglegate)

| Package | Version | Why |
|---|---|---|
| @openc3/js-common | 7.4.1 | COSMOS API client, auth, dev-server plugin |
| @openc3/vue-common | 7.4.1 | COSMOS page components (TopBar, dialogs) |
| single-spa-vue | 3.0.1 | Mounts the page in COSMOS |

vue, vue-router, pinia, vuetify and single-spa are provided by COSMOS at runtime (marked `external` in vite.config.js).

**Removed 2026-11-09:** axios (replaced by `fetch`), date-fns, lodash, sprintf-js, @astrouxds/astro-web-components (all unused).

**Still bundled through COSMOS's own packages** (`@openc3/js-common` and `@openc3/vue-common` pin them; our code doesn't import them):
- **axios 1.20.0: reported vulnerable.** js-common's API client uses it, so it is in the built page. Fix: a COSMOS release with a patched axios, or a pnpm `overrides` entry forcing a patched version (test the page after).
- date-fns 4.4.0, lodash 4.18.1, sprintf-js 1.1.3, @astrouxds/astro-web-components 8.0.0, sass 1.105.0, and the rest of those packages' dependencies.

### JavaScript: build and lint only

| Package | Version |
|---|---|
| vite | 7.3.7 |
| @vitejs/plugin-vue | 6.0.10 |
| vue (build-time compiler) | 3.5.44 |
| eslint | 9.39.5 |
| eslint-plugin-vue | 9.33.0 |
| vue-eslint-parser | 9.4.3 |
| eslint-plugin-prettier | 5.5.7 |
| eslint-config-prettier | 9.1.2 |
| @vue/eslint-config-prettier | 10.2.0 |
| prettier | 3.9.10 |
| globals | 17.13.0 |

The lockfile resolves 301 packages in total, including transitive ones. Tests use only `node --test`, with no test framework package.

## openc3-cosmos-eaglegate-sdls (SDLS plugin)

| Kind | Dependencies |
|---|---|
| Python runtime | None beyond openc3 and the core plugin. The standard library covers CRC, de-randomizing and JSON |
| Python dev | Same as the core: pytest, hypothesis, ruff |
| JavaScript | None (no tool page yet) |

The plugin's sidecar client (`eaglegate_sdls_sidecar_backend.py`) and wire protocol use only the standard library (`hmac`, `hashlib`, `secrets`, `socket`).

## eaglegate-sdls-sidecar (CryptoLib container, Phase 2; sources in `openc3-cosmos-eaglegate-sdls/sidecar/`)

| Component | Version | License | Why |
|---|---|---|---|
| NASA CryptoLib | v1.5.1, commit `5b98c8b2561b22822a9d4e26c959677ed93c815a` (checked at build time) | NOSA 1.3 | All SDLS cryptography. Built from source with `KEY_INTERNAL`, `KEY_CUSTOM` (our key ring, `shim/key_custom`), `SA_INTERNAL`, `MC_DISABLED` and `CRYPTO_LIBGCRYPT`, using upstream's flags |
| libgcrypt | 1.10.1-3+deb12u1 (Debian bookworm) | LGPL-2.1+ | CryptoLib's crypto backend |
| libgpg-error | 1.46-1 (Debian bookworm) | LGPL-2.1+ | Needed by libgcrypt |
| Base image | `python:3.12-slim-bookworm@sha256:935c3c5b…03df` (Python 3.12.16, Debian 12.15) | PSF, Debian | Runtime. Pinned by digest |
| Build stage only | build-essential, cmake, git (Debian bookworm) | various | Compile CryptoLib and the shim. Not in the runtime image |

The sidecar's Python code uses only the standard library. Its tests use `unittest` in the image, and pytest in the dev venv. Real keys (`key_source: custom`, 2026-11-16) add no package: the key file is read with `json`, and the ring is CryptoLib's own custom key interface.

**Version rule:** v1.5.2 (2026-11-04) is the latest release. It was skipped because it was less than two weeks old when pinned (DECISIONS.md D7). Re-check, then bump `CRYPTOLIB_TAG` and `CRYPTOLIB_COMMIT` in the Dockerfile.

## Not packages, but trusted at runtime

- **OpenC3 COSMOS** containers (see `cosmos/`) and their Valkey and bucket services.
- **NOS3** (simulator only, test environment).
