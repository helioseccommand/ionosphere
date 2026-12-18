# ionosphere Wire & Admin Contract (v1)

OCI replacement for `infra/net-guard` (Compose service stays `net-guard`):

- **DNS (`:53` UDP + TCP):** Source IP identifies run; unregistered sources receive `REFUSED`; strict `valid_qname` blocks NUL-byte smuggling; A/AAAA only; 512B UDP `TC` truncation; per-run DNS tunnel volume budgets (`MAX_QUERIES`, `MAX_DISTINCT_NAMES`, `MAX_NAMES_PER_PARENT`).
- **L4 Transparent TCP Gateway (`:8472`):** Recovers synthetic destination via `getsockopt(SO_ORIGINAL_DST)`, enforces `mesosphere` + platform CIDR floor, bidirectional idle relay, `egress_cap` cancellation.
- **Admin HTTP (`:8771`):** Rejects **any** request from a registered run subnet with `403` regardless of token; fail-closed without `NET_GUARD_ADMIN_TOKEN`; `GET /healthz`, `POST /runs/{run_id}/attach`, `DELETE /runs/{run_id}`.
- **Built-in subcommands:** `ionosphere healthcheck`, `ionosphere check-ca`.
