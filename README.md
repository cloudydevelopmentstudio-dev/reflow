# reflow

[![ci](https://github.com/cloudydevelopmentstudio-dev/reflow/actions/workflows/ci.yml/badge.svg)](https://github.com/cloudydevelopmentstudio-dev/reflow/actions/workflows/ci.yml)

reflow is the order and payment backend for a shop that sells digital goods: licence keys, downloads, subscriptions. It handles accounts, the catalogue, coupons, checkout, payment confirmation from the provider, delivery, refunds and the back-office checks that keep the books straight.

Python 3.12, FastAPI, SQLAlchemy 2 (async), PostgreSQL. No queue broker and no cache server are required to run it; the places where one would be added are called out below.

Most of the code is not about the happy path. A checkout looks simple until a client retries a request after a timeout, the payment provider sends the same webhook three times, two people buy the last key in the same millisecond, somebody edits their JWT, or the delivery system is down for an hour. Each of those situations is written down as a test, and the API is expected to stay correct in all of them.

---

## Contents

1. [How an order moves through the system](#how-an-order-moves-through-the-system)
2. [Features](#features)
3. [Security model](#security-model)
4. [API reference](#api-reference)
5. [Data model](#data-model)
6. [Running it](#running-it)
7. [Configuration](#configuration)
8. [Tests](#tests)
9. [Design decisions](#design-decisions)
10. [Known limits and roadmap](#known-limits-and-roadmap)

---

## How an order moves through the system

```
                     ┌──────────────────────────────┐
 POST /orders  ────► │ awaiting_payment             │ ── 15 min, never paid ──► cancelled
 Idempotency-Key     │ stock reserved               │                           stock + coupon released
 optional coupon     │ coupon redemption claimed    │ ── customer cancels ────► cancelled
                     └──────────────┬───────────────┘
                                    │ signed webhook: payment_intent.succeeded
                                    │ amount and currency match the order
                                    ▼
                     ┌──────────────────────────────┐
                     │ paid                         │  + outbox event "order.paid"
                     └──────────────┬───────────────┘    (same database transaction)
                                    │ outbox relay, retried with backoff
                                    ▼
                     ┌──────────────────────────────┐
                     │ fulfilled                    │
                     └──────────────┬───────────────┘
                                    │ admin refund
                                    ▼
                     ┌──────────────────────────────┐
                     │ refunded                     │  + outbox event "order.refunded"
                     └──────────────────────────────┘    delivery revoked downstream
```

The arrows are the only legal transitions. They live in one table in `app/services/lifecycle.py`, and every status change in the codebase goes through `transition()`. Trying to move a cancelled order to paid, or refund an order that was never paid, raises instead of silently writing a bad state.

---

## Features

### Accounts and sessions
- Registration with email normalisation and a 12-character minimum password.
- Passwords hashed with **Argon2id**.
- Login returns a **15-minute JWT access token** and an **opaque refresh token** valid for 30 days.
- **Refresh-token rotation**: every refresh token works once. Tokens from the same login share a family; presenting a token that was already used revokes the whole family, because it means two parties hold a copy.
- **Logout** revokes the current login session. **Logout everywhere** and **password change** bump a per-user token version, which invalidates every access token already issued, on every device.
- **Per-account lockout** after 5 failed logins for 15 minutes, on top of per-IP rate limiting.
- Unknown email, wrong password and locked account all return the same response and cost the same Argon2 work, so the login endpoint can't be used to find out who has an account.

### Catalogue
- Products with SKU, price in cents, currency and stock.
- Public reads, admin-only writes.
- Stock protected three ways: a row lock while ordering, an optimistic version column, and a `CHECK (stock >= 0)` in the database.

### Coupons
- Percentage discounts with a global redemption cap and optional expiry.
- Redemption is claimed with `UPDATE coupons SET redeemed = redeemed + 1 WHERE code = ? AND redeemed < max_redemptions`. If two checkouts race for the last use, only one row update succeeds.
- The discount is rounded down, never the price, and computed on the server from database prices.
- A cancelled or expired order gives its redemption back.

### Orders
- `Idempotency-Key` header required. The key is unique per user in the database, so a retried request returns the original order with `200` instead of creating a second one.
- Duplicate lines are merged before checking stock.
- Totals (`subtotal`, `discount`, `total`) always come from the database. The client sends product IDs and quantities, nothing else.
- Customers can cancel only before payment.
- **Reservation expiry**: a background sweeper cancels orders left unpaid for 15 minutes and returns stock and coupon redemptions, so abandoned checkouts don't lock inventory.

### Payments
- Payment intents are created once per order; calling the endpoint again returns the same intent.
- Webhooks are verified on the **raw request bytes** with HMAC-SHA256 over `timestamp.body`, compared in constant time, inside a 5-minute window. The header format is the same as Stripe's.
- Each provider event ID is stored. A retried webhook is acknowledged with `duplicate` and changes nothing.
- The paid amount and currency must match the order exactly.
- The event ID that confirmed payment is stored on the order, which is what reconciliation checks later.

### Delivery: transactional outbox
- When an order becomes paid, an `order.paid` event is written **in the same transaction**. There is no window where the order is paid but the event is lost, or the event exists for a payment that rolled back.
- A relay processes due events, each in its own transaction, so one failing event never blocks the others.
- Failures are retried with exponential backoff (2, 4, 8, 16 s… capped at 5 minutes). After 5 attempts the event is marked **dead** with its last error kept.
- Admins can list dead letters and put them back in the queue once the downstream problem is fixed.
- Handlers are idempotent: an event delivered twice has no extra effect.

### Back office
- Create coupons.
- Refund a paid or fulfilled order with a reason; an `order.refunded` event revokes delivery.
- **Reconciliation report**: orders by status, revenue per currency, paid orders with no payment event behind them, unpaid orders past twice the reservation window, dead letters, and one `healthy` flag for alerting.

### Operations
- `/healthz` (process up) and `/readyz` (database reachable).
- `/metrics` in Prometheus format: request counts by route and status, latency histograms, outbox backlog, dead-letter count.
- JSON logs with a request ID on every line, echoed back in `X-Request-ID`.
- **Audit log** for registrations, logins, lockouts, logout-all, password changes, product and coupon creation, refunds, expiries and dead-letter retries.
- Multi-stage Docker image running as a non-root user, with a health check.
- CI: lint, tests and Docker build on every push and pull request.

---

## Security model

| Attack | Defence | Covered by |
|---|---|---|
| Token with `alg: none` | Accepted algorithms pinned to HS256 | `test_alg_none_token_is_rejected` |
| Token re-signed with another key | Signature verified, `iss`, `aud`, `iat`, `nbf`, `exp`, `jti`, `ver` required | `test_token_signed_with_another_key_is_rejected` |
| Editing `role: admin` into a token | Role read from the database on every request | `test_role_claim_is_never_trusted` |
| Expired token, token for another service | `exp` and `aud` enforced | `test_expired_token_and_wrong_audience_are_rejected` |
| Using the refresh token as a bearer token | Refresh tokens aren't JWTs and fail validation | `test_refresh_token_cannot_be_used_as_access_token` |
| Stolen access token | Token version: logout-all and password change kill it | `test_access_tokens_die_on_logout_all_and_password_change` |
| Stolen refresh token | Rotation with reuse detection | `test_refresh_rotation_and_reuse_detection` |
| Password guessing on one account | Lockout after 5 failures, even the right password is refused while locked | `test_account_locks_after_repeated_failures_even_with_right_password` |
| Password spraying from one IP | Token-bucket limit on `/auth/*` | `test_auth_rate_limit` |
| Finding out who is registered | Identical response and timing | `test_wrong_password_and_unknown_user_look_the_same` |
| Registering as admin | Input models reject unknown fields | `test_cannot_register_as_admin` |
| Sending your own price, status or total | Same | `test_cannot_send_own_price_or_status` |
| Negative, zero or absurd quantities | Bounded fields | `test_negative_zero_and_huge_quantities` |
| Reading, paying or cancelling another user's order | Ownership checked in one place, 404 for everything not yours | `test_idor_on_every_order_action` |
| Paying for one item and receiving three | Amount must match the order | `test_webhook_for_someone_elses_intent_with_lower_amount` |
| Unsigned or forged webhook | HMAC verification on raw bytes | `test_unsigned_webhook`, `test_webhook_with_bad_signature_is_rejected` |
| Replaying an old webhook | 5-minute timestamp window | `test_replayed_old_webhook_is_rejected` |
| Replaying with a fresh timestamp | Event-ID de-duplication | `test_replayed_event_with_fresh_timestamp_is_still_deduplicated` |
| Six buyers, one item | Row lock, version column, `CHECK` constraint | `test_race_for_the_last_item` |
| Three buyers, single-use coupon | Guarded `UPDATE` | `test_race_for_a_single_use_coupon` |
| SQL injection | Parameterised queries, strict validation | `test_sql_injection_strings_are_just_data` |
| Memory exhaustion with huge bodies | 64 KB limit, chunked uploads refused, checked before parsing | `test_oversized_body_is_rejected_before_parsing` |
| Clickjacking, MIME sniffing, caching of private data | `CSP default-src 'none'`, `X-Frame-Options: DENY`, `nosniff`, HSTS, `no-store` | `test_security_headers_present` |
| Deploying with development secrets | Startup refuses; docs and OpenAPI disabled outside dev | `app/config.py` |

What this does **not** cover yet: there is no WAF or bot detection in front of it, the rate limiter is per process, and `/metrics` must be kept on an internal network.

---

## API reference

Interactive docs at `/docs` when `REFLOW_ENV=dev`.

### Auth
| Method | Path | Auth | Description |
|---|---|---|---|
| POST | `/auth/register` | none | Create an account |
| POST | `/auth/login` | none | Get an access and refresh token |
| POST | `/auth/refresh` | refresh token | Rotate the refresh token, get a new pair |
| POST | `/auth/logout` | refresh token | End this login session |
| POST | `/auth/logout-all` | bearer | End every session on every device |
| POST | `/auth/password` | bearer | Change password, signs out other devices |
| GET | `/auth/me` | bearer | Current user |

### Catalogue
| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/products` | none | List, `limit` up to 100, `offset` |
| GET | `/products/{id}` | none | One product |
| POST | `/products` | admin | Create a product |

### Orders
| Method | Path | Auth | Description |
|---|---|---|---|
| POST | `/orders` | bearer + `Idempotency-Key` | Create an order, optional `coupon_code` |
| GET | `/orders` | bearer | Your last 100 orders |
| GET | `/orders/{id}` | bearer | One of your orders |
| POST | `/orders/{id}/payment-intent` | bearer | Start payment |
| POST | `/orders/{id}/cancel` | bearer | Cancel before payment |

### Webhooks
| Method | Path | Auth | Description |
|---|---|---|---|
| POST | `/webhooks/payments` | `Signature` header | Payment provider events |

### Admin
| Method | Path | Description |
|---|---|---|
| POST | `/admin/coupons` | Create a coupon |
| POST | `/admin/orders/{id}/refund` | Refund with a reason |
| GET | `/admin/outbox/dead` | Dead-letter events |
| POST | `/admin/outbox/{id}/retry` | Requeue a dead event |
| GET | `/admin/reconciliation` | Consistency report |

### Ops
`GET /healthz`, `GET /readyz`, `GET /metrics`

### Example: a full purchase with curl

```bash
API=http://localhost:8000

curl -s -X POST $API/auth/register -H 'content-type: application/json' \
  -d '{"email":"ada@example.com","password":"correct-horse-battery"}'

TOKEN=$(curl -s -X POST $API/auth/login -H 'content-type: application/json' \
  -d '{"email":"ada@example.com","password":"correct-horse-battery"}' | jq -r .access_token)

curl -s -X POST $API/orders -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' -H "Idempotency-Key: $(uuidgen)" \
  -d '{"items":[{"product_id":"<id>","quantity":1}],"coupon_code":"LAUNCH20"}'
```

---

## Data model

| Table | Purpose | Notable constraints |
|---|---|---|
| `users` | Accounts, role, token version, lockout state | unique email |
| `refresh_tokens` | SHA-256 of each refresh token, family, used/revoked flags | unique hash |
| `products` | Catalogue | `stock >= 0`, `price_cents > 0`, version column |
| `coupons` | Discounts | `percent_off` 1–100, `redeemed <= max_redemptions` |
| `orders` | Status, subtotal, discount, total, coupon, payment intent, payment event, refund reason | unique `(user_id, idempotency_key)`, unique payment intent |
| `order_items` | Lines with the unit price at the time of purchase | |
| `processed_webhooks` | Provider event IDs already applied | primary key on event id |
| `outbox` | Pending, processed and dead events with attempts and last error | |
| `audit_log` | Who did what to which object, and when | |

---

## Running it

### Docker (PostgreSQL)

```bash
cp .env.example .env          # set real secrets, see below
docker compose up --build
docker compose exec api python -m app.cli make-admin you@example.com
```

### Local (SQLite, dev mode)

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
uvicorn app.main:app --reload
```

Generate secrets with:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

---

## Configuration

All settings are environment variables with the `REFLOW_` prefix.

| Variable | Default | Notes |
|---|---|---|
| `REFLOW_ENV` | `dev` | Anything else enables production checks and disables `/docs` |
| `REFLOW_DATABASE_URL` | SQLite file | `postgresql+asyncpg://…` in production |
| `REFLOW_JWT_SECRET` | dev value | Required outside dev, at least 32 bytes |
| `REFLOW_JWT_AUDIENCE` | `reflow-api` | |
| `REFLOW_WEBHOOK_SECRET` | dev value | Your provider's signing secret, required outside dev |
| `REFLOW_WEBHOOK_TOLERANCE_S` | `300` | Accepted clock skew for webhooks |
| `REFLOW_ACCESS_TOKEN_TTL_S` | `900` | |
| `REFLOW_REFRESH_TOKEN_TTL_S` | `2592000` | |
| `REFLOW_AUTH_RATE_PER_MIN` | `10` | Per IP, on `/auth/*` |
| `REFLOW_MAX_FAILED_LOGINS` | `5` | Before lockout |
| `REFLOW_LOCKOUT_S` | `900` | |
| `REFLOW_RESERVATION_TTL_S` | `900` | Unpaid orders expire after this |
| `REFLOW_OUTBOX_MAX_ATTEMPTS` | `5` | Before dead-letter |
| `REFLOW_MAX_BODY_BYTES` | `65536` | |
| `REFLOW_ALLOWED_HOSTS` | `["*"]` | Set to your domain in production |

---

## Tests

```bash
pytest -q
ruff check .
```

62 tests in six files, including a fuzzing suite. They run against a real database (SQLite in tests, the same SQLAlchemy code as PostgreSQL), through the real HTTP stack, with no mocks of the application itself. The only thing replaced in tests is a broken outbox handler, to simulate a downstream outage.

### `tests/auth.py`: accounts and sessions
| Test | What it proves |
|---|---|
| `test_register_login_me` | The basic flow works and new users are customers |
| `test_duplicate_email_rejected` | Emails are unique, case-insensitively |
| `test_weak_password_rejected` | Short passwords are refused |
| `test_wrong_password_and_unknown_user_look_the_same` | No user enumeration through login |
| `test_missing_or_tampered_token` | No token or a modified token gets 401 |
| `test_refresh_rotation_and_reuse_detection` | Refresh tokens work once; reuse kills the session |
| `test_logout_revokes_refresh_token` | Logout really ends the session |
| `test_auth_rate_limit` | The 4th request in the window is refused with 429 |

### `tests/orders.py`: checkout and payment
| Test | What it proves |
|---|---|
| `test_only_admin_creates_products` | Customers can't write to the catalogue |
| `test_order_total_is_computed_server_side_and_stock_reserved` | Totals come from the database, stock is reserved |
| `test_idempotency_key_prevents_duplicate_orders` | A retry returns the same order and reserves stock once |
| `test_cannot_oversell` | Ordering more than the stock fails |
| `test_users_cannot_see_each_others_orders` | Orders are private |
| `test_full_payment_flow_with_outbox_fulfilment` | Order → payment → webhook → paid → outbox → fulfilled, and nothing runs twice |
| `test_duplicate_webhook_is_acknowledged_but_not_applied` | One event, one outbox entry |
| `test_webhook_with_bad_signature_is_rejected` | Wrong secret, 400 |
| `test_replayed_old_webhook_is_rejected` | Old timestamp, 400 |
| `test_amount_mismatch_does_not_mark_paid` | Wrong amount leaves the order unpaid |
| `test_cancel_releases_stock_and_paid_order_cannot_be_cancelled` | Cancel returns stock; paid orders can't be cancelled |

### `tests/admin.py`: coupons, expiry, refunds, back office
| Test | What it proves |
|---|---|
| `test_admin_routes_need_admin` | 401 without a token, 403 for customers |
| `test_coupon_discount_is_applied_server_side` | 20% of 39.98 is 7.99, rounded in the customer's favour |
| `test_coupon_cap_is_enforced` | A single-use coupon works once |
| `test_expired_and_unknown_coupons` | Clear errors for both |
| `test_cancelling_gives_the_coupon_back` | The redemption returns to the pool |
| `test_unpaid_orders_expire_and_release_stock_and_coupon` | The sweeper cancels, restocks and frees the coupon, and not before the window |
| `test_paid_order_is_not_expired` | Paid orders are never touched by the sweeper |
| `test_refund_flow_emits_revocation_event` | Refund works once and queues revocation |
| `test_unpaid_order_cannot_be_refunded` | No refunds for money never received |
| `test_failing_handler_goes_to_dead_letter_and_can_be_retried` | 5 failures → dead letter with the error, visible in reconciliation, retried after the fix, order fulfilled |
| `test_reconciliation_flags_paid_order_without_payment_evidence` | A paid order with no payment event is flagged |
| `test_metrics_endpoint` | Prometheus output includes request counts and outbox gauges |

### `tests/attacks.py`: adversarial
| Test | What it proves |
|---|---|
| `test_alg_none_token_is_rejected` | Unsigned tokens fail |
| `test_token_signed_with_another_key_is_rejected` | Forged signature fails |
| `test_role_claim_is_never_trusted` | A valid token claiming admin still gets 403 |
| `test_expired_token_and_wrong_audience_are_rejected` | Both fail |
| `test_refresh_token_cannot_be_used_as_access_token` | Token types can't be swapped |
| `test_access_tokens_die_on_logout_all_and_password_change` | A stolen token stops working on every device |
| `test_account_locks_after_repeated_failures_even_with_right_password` | Lockout holds |
| `test_sql_injection_strings_are_just_data` | Injection strings are rejected or treated as plain values |
| `test_cannot_register_as_admin` | Mass assignment refused |
| `test_cannot_send_own_price_or_status` | Price, status and total can't be injected |
| `test_negative_zero_and_huge_quantities` | All refused |
| `test_idor_on_every_order_action` | Read, pay and cancel on another user's order all return 404 and change nothing |
| `test_webhook_for_someone_elses_intent_with_lower_amount` | Underpayment refused |
| `test_replayed_event_with_fresh_timestamp_is_still_deduplicated` | Re-signing an old event doesn't help |
| `test_unsigned_webhook` | 400 |
| `test_race_for_the_last_item` | Six concurrent buyers, exactly one succeeds, stock ends at 0 |
| `test_race_for_a_single_use_coupon` | Three concurrent checkouts, exactly one gets the discount |
| `test_oversized_body_is_rejected_before_parsing` | 413 |
| `test_security_headers_present` | CSP, frame, HSTS and cache headers on every response |

### `tests/units.py`: pure logic
| Test | What it proves |
|---|---|
| `test_illegal_transitions` | Four forbidden status changes raise |
| `test_legal_path` | awaiting_payment → paid → fulfilled → refunded works |
| `test_signature_roundtrip_and_tamper` | A one-byte change breaks the signature; malformed headers fail |
| `test_token_bucket_blocks_after_burst` | Buckets are per client |

### `tests/fuzzing.py`: fuzzing

Property-based fuzzing with Hypothesis against everything an attacker can reach: the webhook signature parser, tampered webhook payloads, access tokens (random, mutated byte by byte, `alg: none`, guessed secrets) and twelve public endpoints with random JSON, raw bytes, random path segments and hostile signature headers. The invariants are that nothing returns a 500 and nothing forged is accepted.

Measured run (`FUZZ_EXAMPLES=25000 pytest tests/fuzzing.py`): **100,001 generated inputs in 2 minutes 17 seconds, no failures.** It found two real bugs on the way, both fixed:

- a webhook signature containing non-ASCII characters with a current timestamp made `hmac.compare_digest` raise, so the endpoint answered 500 instead of 400;
- a request body of `Infinity` (accepted by Python's JSON parser) crashed FastAPI's default validation error handler while it tried to echo the input back. Validation errors no longer echo client input at all.

CI runs the suite with a smaller example count on every push.

---

## Design decisions

**Why a transactional outbox instead of calling the delivery system directly?**
If the webhook handler marked the order paid and then called delivery, a crash between the two leaves a paid order nobody delivers, and a delivery call before the commit can deliver an order that then rolls back. Writing the event in the same transaction removes both cases. The price is that delivery is asynchronous and handlers must be idempotent.

**Why opaque refresh tokens instead of JWT refresh tokens?**
A refresh token has to be revocable and usable once. That needs a database lookup anyway, so a signed token adds nothing and only the hash is stored.

**Why a token version instead of a JWT blocklist?**
One integer per user is enough to invalidate every token issued before a password change. A blocklist grows forever and has to be checked on every request too.

**Why 404 instead of 403 for other users' orders?**
403 confirms the order exists. Order IDs are UUIDs, but they still show up in emails, logs and screenshots.

**Why integer cents?**
`0.1 + 0.2 != 0.3` in floating point. Money in integers removes a whole class of rounding bugs, and the discount is rounded down explicitly in one place.

**Why both a row lock and an optimistic version on products?**
The lock serialises orders on PostgreSQL. The version column is the safety net when a code path forgets the lock, and the `CHECK` constraint is the last line if both are bypassed.

**Why SQLite in tests?**
Speed and zero setup for contributors. The code only uses features both databases support. CI is the place to add a PostgreSQL service once the project needs PostgreSQL-specific behaviour.

---

## Known limits and roadmap

- **Rate limiter is per process.** Running several API replicas needs the Redis-backed version; the interface in `app/services/throttle.py` is already isolated for that.
- **Payment intents are simulated.** The webhook side already speaks Stripe's signature format; the intent creation is where the Stripe SDK call goes.
- **Tables are created at startup.** Alembic migrations are next.
- **Outbox relay runs inside the API process.** At higher load it moves to its own worker process; `relay_once()` doesn't change.
- **No tracing yet.** OpenTelemetry spans around the request, the database and the relay are planned.
- **No partial refunds or multi-currency orders.**

---

## Project layout

```
app/
  main.py            app factory, security middleware, metrics, background loop
  config.py          settings, refuses dev secrets in production
  db.py              async engine and sessions
  models.py          tables and constraints
  schemas.py         request and response models (strict inputs)
  security.py        Argon2id, JWT, refresh token hashing
  deps.py            current user, admin guard, rate limiting
  cli.py             make-admin command
  routers/
    auth.py          accounts and sessions
    products.py      catalogue
    orders.py        checkout
    webhooks.py      payment provider events
    admin.py         back office
  services/
    lifecycle.py     order state machine
    coupons.py       race-safe redemption
    sweeper.py       expiry of unpaid orders
    outbox.py        relay, backoff, dead-letter
    throttle.py      token-bucket rate limiter
    webhooks.py      signature signing and verification
    metrics.py       Prometheus exposition
tests/
  auth.py  orders.py  admin.py  attacks.py  units.py
```

## License

MIT, see [LICENSE](LICENSE).
