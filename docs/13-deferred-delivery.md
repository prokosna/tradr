# 13. Deferred Delivery and the Brokr

A Transfer handed to a Brokr for an **offline** device, and collected when that device is next online. One way, one Transfer. **It is not sync.** It is Tier 2 only; Tier 0 and Tier 1 are untouched (I1, `no-brokr`).

The Brokr runs **inside the tailnet**, at home. Deliveries are held for 30 days.

## User-visible behaviour

- A device that has been met before but is not reachable now stays in the list as "offline".
- With a Brokr configured, tapping it with files waiting shows "It's offline -- Tradr will deliver this when it's back". The sender sees waiting, then delivered, or expired.
- The recipient collects as soon as it is signed in after a start, on foreground, and every 5 min while the app is resident. Files arrive in Received.
- Without a Brokr, offline tiles are greyed and cannot be tapped.

## Trust: a compromised Brokr can delay, drop or duplicate, and nothing else

- **A device sends only to devices it has met.** Recipient keys come from **Known Devices** (written after every verified direct handshake), never from the Brokr. A changed key is recorded, not refused.
- **What it can tell is only as good as the join token.** `account_tag` and `link_tags` are declared by the device, so the addressing policy keeps strangers' deliveries out of an inbox but proves nothing. The recipient's own checks below are what refuse a sender.
- The challenge signature does not name the Brokr, so a Brokr a device registers with could pass the challenge on and register as that device elsewhere, given that Brokr's join token. It would gain a session, and with it only the powers a compromised Brokr has.
- **The Brokr learns no identity.** The sender's Attestation travels inside the encryption. The Brokr sees recipient and sender Device IDs, total size, time, and an opaque body.

## Envelope ([ADR-0025](adr/0025-hpke-for-deferred-delivery.md); Critical Module, `tradr-identity`)

HPKE base mode: `DHKEM(P-256, HKDF-SHA256)`, `HKDF-SHA256`, `ChaCha20Poly1305`, to the recipient's agreement key.

```
outer header (Brokr-readable): version=1 | recipient_device_id 16 | sender_device_id 16 | enc 65 | total_ciphertext_len u64
records (HPKE seq from 0): [0] manifest, [1..n] item bytes, 1 MiB plaintext each, items back to back
info = "tradr-deferred-v1" || recipient_id || sender_id
AAD  = seq || final_flag
```

The manifest holds `transfer_id`, the sender's `identity_pub`, KeyBinding, Attestation token, `created_at`, and the items (path, size, hash). It is signed with domain tag `tradr-deferred-v1` over `enc || recipient_id || sender_id || created_at || transfer_id || items`.

**Accept only if** all of the following hold:
- the envelope opens;
- the signature verifies;
- the key's DeviceId equals `sender_device_id`;
- the KeyBinding is valid;
- the Attestation passes the seven steps, **with staleness judged at `created_at`**;
- `created_at` is within the last 30 days and at most 300 s in the future;
- the tier is `same-account` or `linked`.

An accepted Attestation can therefore be up to 60 days old; this is documented. Items are verified against their hash as they are staged, and placed through the normal receive path **only once the whole envelope has verified**, so a delivery cut short places nothing.

Tests: RFC 9180 vectors, a negative test per acceptance check, truncation, reordering, re-addressing.

## Brokr (`apps/brokr`: TypeScript, Fastify, SQLite)

Plain HTTP inside the tailnet. Put TLS in front with a reverse proxy or `tailscale serve` if wanted.

| Method | Path | |
|---|---|---|
| GET | `/v1/health` | `{"ok":true}` |
| GET | `/v1/info` | version, limits, `account_salt` |
| POST | `/v1/challenge` | nonce |
| POST | `/v1/register` | `device_id`, `identity_pub`, `join_token`, `account_tag`, `link_tags[]`, signature over `tradr-brokr-v1 || nonce`. Returns a session token |
| PUT | `/v1/deliveries` | upload, streamed; the header is checked against the caller and the limits |
| GET | `/v1/deliveries/inbox` | deliveries addressed to the caller |
| GET | `/v1/deliveries/:id` | download (recipient only) |
| DELETE | `/v1/deliveries/:id` | ack after placement; the body is deleted |
| GET | `/v1/deliveries/outbox` | waiting / delivered / expired |

- Addressing policy: sender and recipient must share an `account_tag` (`BLAKE3(account_id || salt bytes)`) or a `link_tag` (`BLAKE3(link_secret)`).
- Limits: `BROKR_DELIVERY_TTL_DAYS` (default 30). `BROKR_DELIVERY_MAX_BYTES` and `BROKR_STORAGE_MAX_BYTES` have **no default**. There is also a per-sender cap on waiting deliveries. Uploads in progress count towards every limit.
- One session per device: registering ends the earlier one. Unused challenges expire and are capped in number.
- Expiry sweep at start and hourly. Bodies no row names are removed at start only, since an upload in progress has no row yet. No Device IDs in logs. Losing the DB loses only what was waiting.

### Running it

```sh
# .env is git-ignored; compose refuses to start without both values
printf 'BROKR_JOIN_TOKEN=<phrase>\nBROKR_BIND_IP=100.x.y.z\n' > .env
docker compose up -d --build              # docker-compose.yaml: port 8780, /data volume, 10 GiB / 100 GiB limits
```

`BROKR_BIND_IP` is this host's tailnet or LAN address. Docker publishes past the host's firewall and registration is not rate-limited, so never publish it wider.

## Device side

- **`BrokrApi` port**. Its HTTP implementation is `crates/tradr-app/src/brokr/http.rs`, the **only file outside `tradr-oidc` allowed to name `reqwest`** (enforced by `ci/layer-deps.sh`). It follows no redirects, accepts http/https only, and never fetches a JWKS. An address with a user name, password, path, query or fragment is refused. Answers are read up to a fixed size (64 KiB; 4 MiB for the lists), and each exchange except a delivery's body has 60 s.
- Registration happens when configured, whenever the session token is refused, and when the account or the set of Links changed since the session was made. The device refuses a nonce that is not 32 bytes and a salt that is not 16.
- **Collect**: download, open, verify, place, ack. A delivery that fails verification is acked, dropped and counted in Settings. One that cannot be written locally leaves no file behind, stays on the Brokr and does not hold up the others.
  - The ids of placed deliveries are written to `collected.json` **before** the ack is sent, so a failed ack does not cause a second placement. A remembered id is acked without being downloaded.
  - A crash between placing the files and writing the id can still place them twice.
- **Send**: two passes per file (hash for the manifest, then stream it into the upload). The delivery id is recorded with the file names for the outbox view.
- **Known Devices**: `DeviceId → PublicIdentity`, last name, tier, last seen.

### Brokr link

```
tradr://brokr?url=<http(s) url, no path>&token=<join token>
```

- One parser and one writer, both in `tradr-app::brokr`.
- Unknown parameters are ignored. A missing, duplicated or empty `url` or `token` is refused.
- `connect_brokr_link` takes the pasted link (whitespace trimmed). `brokr_link` returns the link, only on **Show link**.
- **The link is the token**: never log it, and never echo it in errors.
- The OS does not register `tradr://`, and there is no QR. The link is pasted.

## Not here

Rendezvous, relay, FCM, linking through a Brokr, the revocation list, a WebSocket, automatic config sharing between devices.
