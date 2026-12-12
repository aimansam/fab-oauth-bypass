# Flask-AppBuilder OAuth Email Whitelist Bypass (CWE-285)

**Affected**: Flask-AppBuilder ≤ 5.3.1 (current release, 2026-11-26); still reproducible
on current `master`. Verified live on 4.5.2 (Airflow 2.10.4) and 5.2.2 (this lab:
Airflow 3.4.1 + providers-fab 3.12.0), and statically against every release from
4.5.2 to 5.3.1 (see version matrix below).  
**Impact**: Authentication bypass → unauthorized access to Apache Airflow, Superset, any FAB app  
**Vector**: `re.search(<whitelist entry>, userinfo["email"])` — no `^` anchor (and in
≥ 5.2.2 only a `$`), so a longer domain containing/ending with the entry matches

## The Bug

FAB's OAuth email whitelist feeds each entry straight into `re.search()`:

```python
# FAB <= 5.2.1 (e.g. 4.5.2 shipped by Airflow 2.10.4): views.py:702 — no anchor
re.search(email, userinfo["email"])

# FAB 5.2.2 – 5.3.1 (latest) and master: views.py:741 — PR #2470 added "$" only
re.search(email + "$", userinfo["email"])
```

A whitelist of `["company.com"]` matches `attacker@evilcompany.com` in both versions
(it *contains* / *ends with* `company.com`). With the more common `["@company.com"]`
style, FAB ≤ 5.2.1 also accepts `attacker@company.com.evil.net` (verified live: full
Admin), because a substring match does not require the domain to end there. Upstream
PR #2470 (merged 2026-06-22) only anchored the **end** of the pattern: it blocks that
append, but not sibling domains such as `evilcompany.com` when the whitelist entry has
no `@` boundary.

On Airflow 3 the whitelist is the FAB provider's native
`OAUTH_PROVIDERS[*]["whitelist"]` key (mapped to
`FabAirflowSecurityManagerOverride.oauth_whitelists`). On Airflow 2 this lab fed the
same list through a custom `SECURITY_MANAGER_CLASS` / `oauth_whitelists` attribute.
Both paths end in the view code above.

## Stack (this lab)

| Component | Version |
|-----------|---------|
| Apache Airflow | 3.4.1 (Python 3.13) |
| apache-airflow-providers-fab | 3.12.0 (bundled in the Airflow image) |
| Flask-AppBuilder | 5.2.2 |
| Keycloak | 26.0 |
| PostgreSQL | 15 |

Airflow 3 defaults to `SimpleAuthManager`; `compose.yml` selects
`airflow.providers.fab.auth_manager.fab_auth_manager.FabAuthManager`, which serves the
FAB login page at `/auth/login/` and the OAuth callback at
`/auth/oauth-authorized/<provider>` (Airflow 2 used `/login/` and
`/oauth-authorized/<provider>`). The FAB provider is bundled in the Airflow 3.4.1
image, so no extra install step is needed; `airflow db migrate` creates the FAB tables
and the init container also runs idempotent `airflow fab-db migrate`.

## Affected Versions

| FAB | Whitelist code | Entry `@company.com` vs `user@company.com.evil.net` | Entry `company.com` vs `attacker@evilcompany.com` |
|-----|----------------|------------------------------------------------------|---------------------------------------------------|
| ≤ 5.2.1 (4.5.x, 5.0.x, 5.1.0, 5.2.0, 5.2.1) | `re.search(email, …)` | **bypass** | **bypass** |
| 5.2.2 – 5.3.1 (latest) + current `master` | `re.search(email + "$", …)` | blocked | **bypass** |
| not upstream yet (`^…$` / `re.fullmatch`) | — | blocked | blocked |

The first `$`-anchored release is **5.2.2** (2026-06-23), from PR #2470 (merged
2026-06-22); 5.2.1 and every earlier release has no anchor at all (verified on
4.5.2, 4.5.3, 4.5.4, 4.5.5, 4.6.0, 4.6.4, 4.7.0, 4.8.1, 5.0.0, 5.0.1, 5.0.2,
5.1.0, 5.2.0, 5.2.1; `$` verified on 5.2.2, 5.2.3, 5.3.0, 5.3.1 and `master`). The
current release and `master` still match sibling domains when the entry has no `@`
boundary, so the upstream fix is incomplete. No CVE has been assigned as of
2026-12-12.

What current Airflow pins — all of these ship affected code:

| apache-airflow-providers-fab | Airflow | FAB |
|------------------------------|---------|-----|
| 1.5.1 | 2.10.4 (former lab) | 4.5.2 |
| 1.5.4 | ≥ 2.11.1 | 4.5.4 |
| 2.4.4 | ≥ 3.0.2 | 4.6.3 |
| 3.12.0 (latest) | ≥ 3.0.2 (this lab: 3.4.1) | 5.2.2 |

## Quick Start

```bash
./setup.sh        # pulls images, starts Airflow + Keycloak
./poc.sh           # runs the bypass demo
./teardown.sh      # stops everything
```

`setup.sh` writes a `.env` containing `HOST_IP` (the host's primary address) so that
Keycloak's browser-facing URLs and issuer are reachable from your browser. If you
access the lab through a different hostname, edit `.env` and re-run `./setup.sh`.

## Pre-created Users (Keycloak)

| User | Email | Password | Should access? |
|------|-------|----------|---------------|
| legit | legit@company.com | password | Yes |
| attacker | attacker@evilcompany.com | password | **No** (but gets in) |
| hacker | hacker@notcompany.com | password | **No** (but gets in) |
| control@evil.net | control@evil.net | password | **No** — correctly blocked (negative control) |

## Manual Demo

1. `./setup.sh`
2. Open http://localhost:18080/auth/login/ → "Sign In with keycloak"
3. Login as `attacker` / `password`
4. You're in with **Admin** role — full access to DAGs, connections, variables

> The demo config auto-registers OAuth users with `AUTH_USER_REGISTRATION_ROLE = "Admin"`,
> so a bypass lands as Admin. A default deployment would grant whatever role that setting
> specifies — the bypass is the unauthorized account creation itself.

> **Note**: Keycloak's browser URLs use `http://${HOST_IP}:28080` (see `.env`) so the
> OIDC issuer is consistent for the browser and the Airflow container. The container
> reaches Keycloak over the compose network as `keycloak:28080`; no `/etc/hosts` edit
> is required.

## Ports

- Airflow: http://localhost:18080
- Keycloak admin: http://localhost:28080 (admin/admin)

## PoC Output

```
Email                                    Access Status
------------------------------------------------------------------------
  legit@company.com                        IN     OK (Admin)
  attacker@evilcompany.com                 IN     BYPASS → Admin
  hacker@notcompany.com                    IN     BYPASS → Admin
  control@evil.net                         OUT    BLOCKED

[+] Control: control@evil.net was blocked — whitelist is enforced

[!] 2 unauthorized login(s) — whitelist bypassed
    Attacker bought evilcompany.com → full Airflow Admin

Root cause:
  flask_appbuilder/security/views.py — AuthOAuthView.oauth_authorized()
  FAB 5.2.2 (running here): re.search("company.com$", "attacker@evilcompany.com") → MATCH
  FAB <= 5.2.1:            re.search("company.com",  "attacker@company.com.evil.net") → MATCH
  "$" anchors only the end — a longer domain ending in the whitelisted string still matches
```

## Why the Control Matters

`control@evil.net` does not contain `company.com`, so a working whitelist must reject it.
It is rejected (FAB flashes *"You are not authorized."* and redirects to `/auth/login/`),
which proves the whitelist check is active. Therefore the two logins above are not
"whitelist missing" — they pass *because* `re.search("company.com$", ...)` matches
`evilcompany.com` / `notcompany.com`.

The installed code was verified byte-for-byte against upstream
`Flask-AppBuilder==5.2.2` (`sha256 845626e97a7d3e27aecbdc2589bfd3bbfecadd9f22bbce2cb516e6e723017ad6`,
views.py:741). The earlier 4.5.2 run is the same code path without the `$`
(`sha256 d173757f30e7c8a710d5b410332a8b4f247cb92473edfc46223fb89ba1cdbf32`).

`poc.sh` exits with the number of successful bypasses (`0` = not vulnerable);
exit code `99` means the negative control got in, i.e. no whitelist enforcement at all.
