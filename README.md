<div align="center">

<img src="assets/banner.svg" alt="Zero-Trust IdP Mesh, engineered end-to-end by Vignesh Yadala" width="100%">

<br>

![Status](https://img.shields.io/badge/STATUS-COMPLETE-2dd4bf?style=for-the-badge&labelColor=1a1024)
![Python](https://img.shields.io/badge/PYTHON-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white&labelColor=1a1024)
![FastAPI](https://img.shields.io/badge/FASTAPI-0.143-009688?style=for-the-badge&logo=fastapi&logoColor=white&labelColor=1a1024)
![Docker](https://img.shields.io/badge/DOCKER-COMPOSE-2496ED?style=for-the-badge&logo=docker&logoColor=white&labelColor=1a1024)
![Redis](https://img.shields.io/badge/REDIS-BLOOM-ff3b5c?style=for-the-badge&logo=redis&logoColor=white&labelColor=1a1024)
![Tests](https://img.shields.io/badge/TESTS-193%20PASSING-8b5cf6?style=for-the-badge&labelColor=1a1024)

<a href="https://vigneshyadala.github.io/zero-trust-idp-mesh/">
<img src="https://img.shields.io/badge/🚀_LIVE_DEMO-RECORDED_RUN-2dd4bf?style=for-the-badge&labelColor=1a1024" alt="Live demo"/>
</a>

**[About](#-about) · [Features](#-features) · [Architecture](#-architecture) · [Quick start](#-quick-start) · [Demo](#-demo-sign-in-and-replay-test) · [Security](#-security) · [Developer](#-developer)**

</div>

---

## 📌 About

A decentralized, zero-trust identity provider built with Python and FastAPI. It replaces username and password tables with **Decentralized Identifiers (DIDs)**, **WebAuthn passkeys (FIDO2)** and cryptographic identity anchoring, and speaks standard **OpenID Connect / OAuth 2.0** so any application can sign users in with it.

There is no password to phish or leak. The user's DID private key is created in the browser and never leaves it, and every sign-in is checked by a zero-trust policy engine before a token is issued.

New to the flow? Read [How it works](docs/how-it-works.md), a walkthrough with a sequence diagram.

> Designed and built end to end by [Vignesh Yadala](https://vigneshyadala.github.io/portfolio/). Released under the [MIT License](LICENSE).

## ✨ Features

| | Feature | What it does |
|---|---------|--------------|
| 🔑 | **OIDC / OAuth 2.0 server** | Discovery, JWKS, authorization code flow with mandatory PKCE (S256), EdDSA-signed JWTs, single-use 60-second codes, exact redirect matching |
| 🪪 | **DID identities** | `did:key` (ed25519) generated in the browser, resolver at `/did/{did}`, simulated hash-chained ledger anchoring |
| 👆 | **Passkey login** | WebAuthn registration and sign-in bound to a DID, no passwords anywhere |
| 🛡️ | **Zero-trust policy engine** | Risk score from IP blocklist, device and user-verification signals and time of day; high risk blocks issuance and burns the code |
| 🚫 | **Token revocation** | `POST /revoke` (RFC 7009 style), in-memory or Redis Bloom filter store, fails closed if Redis is down |
| 🔍 | **Introspection** | `POST /introspect` (RFC 7662 style) so resource servers see revocation immediately |
| 📜 | **Audit log and admin dashboard** | Token issued, denied and revoked events, read-only dashboard behind an `X-Admin-Key`, with CSV export |
| ⏱️ | **Rate limiting** | Per-client limits with HTTP 429 and `Retry-After`, blocked requests are audited |
| 🧪 | **Penetration tests** | 36 attack tests: replay, `alg: none`, algorithm confusion, tampering, PKCE downgrade, redirect abuse and more |
| 🐳 | **Deployment** | Non-root Docker image, compose stack with Redis and Traefik, local HTTPS, production TLS configuration |

## 🛠️ Tech stack

![Python](https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white)
![Pydantic](https://img.shields.io/badge/Pydantic-E92063?style=flat-square&logo=pydantic&logoColor=white)
![WebAuthn](https://img.shields.io/badge/WebAuthn-FIDO2-4285F4?style=flat-square)
![JWT](https://img.shields.io/badge/JWT-EdDSA-000000?style=flat-square&logo=jsonwebtokens&logoColor=white)
![Redis](https://img.shields.io/badge/Redis-DC382D?style=flat-square&logo=redis&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-2496ED?style=flat-square&logo=docker&logoColor=white)
![Traefik](https://img.shields.io/badge/Traefik-24A1C1?style=flat-square&logo=traefikproxy&logoColor=white)
![Pytest](https://img.shields.io/badge/Pytest-0A9EDC?style=flat-square&logo=pytest&logoColor=white)

## 🧩 Architecture

**Sign-in flow**

```
  Browser                    IdP (FastAPI)                      Relying party
     |                             |                                  |
     |   1. /authorize (PKCE)      |                                  |
     |---------------------------->|                                  |
     |   2. passkey sign-in (DID)  |                                  |
     |<--------------------------->|                                  |
     |                             |-- risk score (policy engine)     |
     |                             |-- audit event                    |
     |   3. redirect with code     |                                  |
     |<----------------------------|                                  |
     |                             |   4. /token (code + verifier)    |
     |                             |<---------------------------------|
     |                             |   5. EdDSA access + ID token     |
     |                             |--------------------------------->|
     |                             |   6. /introspect (is it active?) |
     |                             |<---------------------------------|
```

**Deployment**

```
  Internet ──> Traefik (TLS, HSTS) ──> App (FastAPI, non-root) ──> Redis (Bloom filter, password)
               only published port     private Docker network      internal network only
```

| Service | Tech | Role |
|---------|------|------|
| Traefik | Traefik | TLS termination, HTTP to HTTPS redirect, the only published port |
| App | FastAPI + Uvicorn | OIDC endpoints, passkeys, policy engine, admin dashboard |
| Redis | Redis | Revocation Bloom filters (optional, in-memory store by default) |

## 🚀 Quick start

**Run locally**

```
python -m venv .venv
source .venv/Scripts/activate      # Git Bash on Windows
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Interactive API docs: http://127.0.0.1:8000/docs. Health check: `/health`. Service version: `/version`.

**Run the tests and the release check**

```
python -m pytest -v
python scripts/release_check.py
```

The release check changes nothing. It confirms the docs, test counts and tracked files agree.

**Run with Docker (app, Redis, Traefik, local HTTPS)**

```
python scripts/gen_dev_cert.py
echo "IDP_ADMIN_KEY=choose-a-long-random-value" > .env
echo "REDIS_PASSWORD=choose-another-long-random-value" >> .env
docker compose -f docker-compose.yml -f docker-compose.local.yml up -d --build
```

The service is then at https://localhost:8443 (self-signed certificate, so the browser shows a warning) and http://localhost:8000 redirects to it. Stop with:

```
docker compose -f docker-compose.yml -f docker-compose.local.yml down
```

<details>
<summary><b>⚙️ Configuration reference</b></summary>

<br>

| Variable | Purpose | Default |
|----------|---------|---------|
| `IDP_ISSUER` | Token issuer URL | `http://localhost:8000` |
| `IDP_RP_ID` | WebAuthn relying party ID | `localhost` |
| `IDP_RP_ORIGIN` | WebAuthn origin | `http://localhost:8000` |
| `IDP_REQUIRE_UV` | Require WebAuthn user verification | `1` |
| `IDP_DEV_LOGIN` | Development-only login (never in production) | `0` |
| `IDP_REDIS_URL` | Use the Redis Bloom revocation store | unset (in-memory) |
| `REDIS_PASSWORD` | Docker compose only: Redis password, required by the compose stack | none; set it in `.env` |
| `IDP_BLOCKED_NETWORKS` | Comma-separated CIDRs the policy engine blocks | none |
| `IDP_ALLOWED_HOURS` | Allowed hours, `start-end`, in the policy time zone | `6-22` |
| `IDP_TIMEZONE` | Policy time zone, an IANA name such as `Asia/Kolkata`; unknown names fall back to UTC | server local time (`UTC` in Docker) |
| `IDP_DENY_THRESHOLD` | Risk score that blocks issuance | `70` |
| `IDP_ADMIN_KEY` | Admin dashboard key (dashboard off if unset) | unset |
| `IDP_AUDIT_FILE` | Also write audit events to this JSON-lines file | unset |
| `IDP_RATE_LIMIT` | Requests per window per client, `requests/seconds`, or `off` | `30/60` |
| `IDP_INTROSPECTION_KEY` | Key for `POST /introspect` (endpoint off if unset) | unset |

</details>

## 🔌 Endpoints

| Method | Path | Purpose | Protection |
|--------|------|---------|------------|
| GET | `/.well-known/openid-configuration` | OIDC discovery document | public |
| GET | `/jwks.json` | Public signing key (EdDSA) | public |
| GET | `/authorize` | Start a sign-in | registered client and `redirect_uri`, PKCE S256 required |
| GET | `/login` | Passkey login page | pending `request_id` |
| POST | `/webauthn/register/options`, `/webauthn/register/verify` | Register a passkey for a DID | DID proof plus WebAuthn attestation |
| POST | `/webauthn/login/options`, `/webauthn/login/verify` | Sign in with a passkey | WebAuthn assertion |
| POST | `/token` | Exchange a code for tokens | one-time code, PKCE verifier, policy engine, rate limit |
| POST | `/revoke` | Revoke a token | rate limit, always answers 200 |
| POST | `/introspect` | Is this access token still active? | `X-Introspection-Key`, rate limit |
| GET | `/did/{did}` | Resolve a `did:key` to its DID document | public |
| POST | `/ledger/anchor` | Anchor a DID document on the simulated ledger | signature by the DID |
| GET | `/ledger/chain` | Read the hash-chained ledger | public |
| GET | `/admin` | Audit dashboard page | the data needs the admin key |
| GET | `/admin/api/summary`, `/admin/api/events`, `/admin/api/events.csv` | Audit counts, events and CSV export | `X-Admin-Key`, rate limit |
| GET | `/health`, `/version` | Liveness and version | public |

A step-by-step walkthrough with a sequence diagram is in [docs/how-it-works.md](docs/how-it-works.md).

## 🎬 Demo: sign-in and replay test

> 🚀 **No setup?** Watch a [recorded run in your browser](https://vigneshyadala.github.io/zero-trust-idp-mesh/): the sign-in flow, the refused replay and all 36 attack tests. It replays a local run and does not talk to a server.

A manual end-to-end check that takes about three minutes. Any free port works; 23456 is used here (see [Troubleshooting](#-troubleshooting) if port 8000 is blocked on Windows).

**1️⃣ Start the server**

```
IDP_ADMIN_KEY=localtest IDP_ISSUER=http://localhost:23456 IDP_RP_ORIGIN=http://localhost:23456 uvicorn app.main:app --port 23456
```

**2️⃣ Open this link in Chrome**

```
http://localhost:23456/authorize?response_type=code&client_id=demo-client&redirect_uri=http%3A%2F%2Flocalhost%3A8080%2Fcallback&scope=openid&state=abc&nonce=n1&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256
```

**3️⃣ Sign in with a passkey.** Create an identity, register a passkey and sign in. Chrome ends on `localhost:8080/callback?code=...`, which will not load because nothing listens on port 8080. That is expected. Copy the value after `code=` and before `&state`.

**4️⃣ Exchange the code within 60 seconds.** The verifier matches the code challenge in the link (it is the sample from RFC 7636):

```
curl -s -X POST http://localhost:23456/token -d grant_type=authorization_code -d code=PASTE_CODE_HERE -d redirect_uri=http://localhost:8080/callback -d client_id=demo-client -d code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk
```

Expected: JSON with an `access_token`, an `id_token`, `token_type` `Bearer` and `expires_in` 3600.

**5️⃣ Replay test.** Run the same command again. Expected: an `invalid_grant` error, because an authorization code works only once.

**6️⃣ Check the audit log.** Open http://localhost:23456/admin, enter the key `localtest` and click Load. Expected: one `token_issued` success row and one `token_denied` error row for the replay. Click **Download CSV** to save the events as `audit-events.csv`.

> The key `localtest` is for local testing only. Use your own value in any real deployment.

## 🔒 Security

- ✅ Mandatory PKCE (S256), single-use 60-second authorization codes, exact `redirect_uri` matching
- ✅ EdDSA signing with the algorithm pinned on verification (no `alg: none`, no HS256 confusion)
- ✅ Every token carries a `jti`; revoked tokens are rejected, and the Redis store fails closed
- ✅ Tokens and authorization codes are never written to the audit log
- ✅ Non-root Docker image with a health check and no secrets baked in; only Traefik is published
- ✅ Private signing key (`keys/`), passkey credentials (`data/`), `.env` and certificates are git-ignored
- ✅ All commits are signed (SSH signing)

<details>
<summary><b>⚠️ Known limits (read before deploying)</b></summary>

<br>

- `IDP_DEV_LOGIN=1` enables a development-only login that trusts the `login_hint` DID without proof. It is off by default and must never be enabled in a deployed environment.
- Authorization codes are stored in memory (single process).
- The policy engine's known-device signal is a placeholder assumed true. The user-verification signal is real but only changes decisions when `IDP_REQUIRE_UV=0`, since the default refuses logins without user verification.
- Behind a proxy, the app trusts forwarded client addresses from any source (`--forwarded-allow-ips=*`). This is acceptable only because the app is reachable solely through Traefik on a private network.
- Redis requires a password in the compose stack and is reachable only from the internal Docker network. There is no TLS between the app and Redis.
- Production TLS (Let's Encrypt) is configured and validated but has not been run against a live domain.

</details>

## 📸 Screenshots

**Landing page**

![Landing page](docs/screenshots/home.png)

**What is inside**

![Feature overview](docs/screenshots/features.png)

**Admin audit dashboard**, unlocked with the admin key. Successful token issues appear with a green badge:

![Admin dashboard with successful tokens](docs/screenshots/admin-success.png)

**Replay test.** Reusing an authorization code is refused with `invalid_grant` and logged as a denied request:

![Admin dashboard with a denied replay](docs/screenshots/admin-denied.png)

## 📁 Project layout

```
app/core/           settings and JWT signing
app/did/            ed25519 keys, did:key resolver, DID documents
app/ledger/         simulated ledger anchoring of DID documents
app/oidc/           OIDC / OAuth 2.0 endpoints, PKCE, client registry
app/passkeys/       WebAuthn registration and login, credential store
app/policy/         zero-trust risk scoring and enforcement
app/revocation/     token revocation (in-memory and Redis Bloom filter)
app/introspection/  token introspection for resource servers (RFC 7662 style)
app/ratelimit/      per-client rate limiting
app/home/           landing page (/) with a live status strip
app/audit/          audit log of authentication events
app/admin/          admin API and dashboard page
app/web/            HTML, CSS and JavaScript pages
deploy/traefik/     reverse proxy routing and TLS configuration
scripts/            helper scripts (development certificate generator, release check)
tests/              pytest suite, including the penetration tests
docs/               how-it-works walkthrough, test evidence and the final report
assets/             README banner
```

Project status by week:

| Week | Scope | State |
|------|-------|-------|
| 1 | OIDC / OAuth 2.0 server, ed25519 DIDs, repo rules | ✅ Complete |
| 2 | WebAuthn passkeys, simulated ledger anchoring | ✅ Complete |
| 3 | Zero-trust policy engine, token revocation, admin dashboard | ✅ Complete |
| 4 | Penetration tests, Docker + Traefik deployment, final report | ✅ Complete |

The test suite has 193 automated tests passing (1 skipped: the live-Redis test, which runs only when `IDP_REDIS_URL` is set). Attack-test results are in `docs/pentest-results.txt` and the final report is in `docs/report/`.

## 🩺 Troubleshooting

**`[WinError 10013]` when starting the server on Windows.** Windows can reserve whole blocks of ports (Hyper-V, WSL and Docker often do), and port 8000 may fall inside one. List the reserved ranges in Git Bash:

```
netsh interface ipv4 show excludedportrange protocol=tcp
```

Pick any port outside every listed range, for example 23456, and start the server there:

```
uvicorn app.main:app --port 23456
```

If you sign in with passkeys or check tokens on a non-default port, set `IDP_ISSUER` and `IDP_RP_ORIGIN` to the same address, for example `http://localhost:23456`, so the issuer and WebAuthn origin match the address in the browser.

## 🌿 Branching

Feature branches (`feat/...`, `docs/...`, `fix/...`) merged into `main` with `--no-ff`.

## 👤 Developer

| | |
|---|---|
| **Name** | Vignesh Yadala |
| **Role** | Designed and built end to end |
| **GitHub** | [@Vigneshyadala](https://github.com/Vigneshyadala) |
| **Portfolio** | [vigneshyadala.github.io/portfolio](https://vigneshyadala.github.io/portfolio/) |
| **License** | [MIT](LICENSE), © 2026 Vignesh Yadala |

<div align="center">

Built with Python, FastAPI, WebAuthn and Docker.

<sub>© 2026 Vignesh Yadala · MIT License</sub>

</div>
