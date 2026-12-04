# Phase 0 spike — netbird-server 0.84.1

What the RFC 0010 spike measured on a real server
(`netbirdio/netbird-server:0.84.1`, SQLite, run by
`scripts/live-netbird.sh` under podman). `task test:live-netbird` replays
the CRUD half of it (`crates/adapters-outbound/tests/live_netbird.rs`);
the wiremock contract tests (`tests/netbird_gateway_contract.rs`) pin the
answers below.

## Bootstrap and tokens (Q1, D11, D13)

- `GET /api/instance` (no auth) answers `{"setup_required": true}` on a
  fresh server. `POST /api/setup` with `create_pat: true` creates the owner
  and returns an `nbp_…` PAT; a second call answers `412`.
- **Q1 settled: no.** `server.auth.owner` in `config.yaml` disables
  `/api/setup` and yields no PAT: it can't replace `/api/setup` for a
  non-interactive bootstrap (v0.4 managed mode keeps `/api/setup`).
- `GET /api/instance/version` needs auth (D13 uses it as the readiness
  probe). `Authorization: Token` and `Bearer` both work with a PAT.
- A service user is `POST /api/users` (`is_service_user: true`). PAT
  `expires_in` is 1..365 days. A service user can create and delete its own
  PATs (D11 works with the operator's own token).
- `GET /api/users/current` answers `403` for a service user; `GET
  /api/users` lists every user, service users included: the operator finds
  its service user by name there.
- `last_used` of a PAT is stamped by the request reading it: the token in
  use is the one with the latest `last_used` (used when status has none).

## Writes (D9)

- **D9 confirmed.** `PUT` replaces the whole object: an omitted field is
  reset (route `skip_auto_apply`, account settings). Unknown and read-only
  fields in the body are ignored, so read → modify → `PUT` back is safe.
  The client keeps every unknown field in a flattened `rest` map.

## Per kind

| Kind | Finding |
| --- | --- |
| Group (D3/D4) | Duplicate name on create → `409`; a `PUT` rename onto a taken name is **accepted** (the reconcile refuses it itself). `DELETE` of a missing group → `400 "not found"` (other kinds `404`); of a group in use → `400 "linked"` (`GroupInUse`). |
| SetupKey (D10, D27) | **D27 confirmed**: the read key is masked, 5 chars + `****`. **D10 deviates**: `PUT` applies only `revoked` and `auto_groups`; un-revoking → `422`. Every other field change needs a new key. A never-expiring key reads back `expires: 0001-01-01…` (parsed as none). |
| Policy | Ports with protocol `all` → `422`. `destinations: []` next to a `destinationResource` → `422` (the client omits empty lists). |
| Route | `network` and `domains` together → `422`; a domain route reads back a placeholder network `192.0.2.0/32`; `network_id` is 1–40 chars. |
| NameserverGroup | Names unique, case-insensitive. |
| DNS settings | `PUT {}` → `404`: the body must carry `disabled_management_groups`. |
| Network | Resource names unique **per account**, not per network. A host address reads back normalized (`10.0.0.1` → `10.0.0.1/32`; drift compares normalized). Deleting a network cascades its resources and routers. **A resource a policy uses is deleted anyway** (checked 2026-12-04): `DELETE /api/networks/{id}/resources/{rid}` → `200 {}` while a rule names it as `destinationResource` or `sourceResource`, and so does deleting the whole network; the rule keeps the gone id (`GET /api/policies/{id}` still shows it), and NetBird accepts a `PUT`/`POST` of a policy naming an unknown resource id. The operator checks the policies itself first (`ResourceInUse`). |
| IdentityProvider (Q2) | `client_secret` is never returned (**Q2 settled**); a `PUT` without it is accepted and keeps it. The issuer must be `https` and reachable at creation. |

## Rate limiting (Q2)

- Enabled by `NB_API_RATE_LIMITING_*` env vars. Over the limit: `429`,
  **no `Retry-After` header** (the operator backs off on its own:
  `RateLimited`). Requests with `User-Agent: terraform-provider-netbird`
  are exempt.

## Not done in the spike

- The weebo5 import table (phase 0 item): the weebo5 repo was out of
  bounds for this run. It belongs with the importer (v0.2).
