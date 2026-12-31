[English](#) | [简体中文](./README.zh-Hans.md)

# KeyCordon

A lightweight reverse proxy for LLM APIs that keeps secrets out of requests. Before a
request leaves the machine it replaces API keys, tokens, private keys and connection-string
credentials in the body with placeholders such as `<SECRET_GITHUB_TOKEN_76fff9b6>`, then restores
them before the response reaches the client. SSE streaming is covered too.
**The upstream model never sees the original secret, and the client still gets a usable result.**

```text
Claude Code / Codex / any SDK
        │
        ▼
  KeyCordon :8318     replace secrets → forward
        │
        ▼
  CLIProxyAPI :8317   any OpenAI / Anthropic / Gemini compatible upstream
        │
        ▼
  model providers
```

## Features

| | |
|---|---|
| **Detection** | Uses [betterleaks](https://github.com/betterleaks/betterleaks) v2 as a Go library, not a copy of its code. Adds rules for env-style assignments, userinfo-less connection strings and prefix-less random tokens (entropy + token ratio + structural allowlist) |
| **Narrow scope** | Only the 27 registered AI endpoints are touched; every other request passes through byte for byte |
| **Prompt caches survive** | Only the byte ranges of matched strings are rewritten, so the rest of the body is untouched. Placeholders are derived by HMAC, so they stay identical across restarts |
| **Memory only** | The mapping lives in memory and is dropped on restart. The only thing on disk is the master key (`0600`), which cannot recover any secret |
| **Caller isolation** | Vaults are separated by client credential, so one caller's placeholders cannot be restored by another |
| **Fails safe** | A failed scan blocks the request (fail-closed). A failed restore passes the response through, so the worst case is a visible placeholder |

## Quick start

Go 1.26+ is required.

```sh
go build -o keycordon ./cmd/keycordon
keycordon serve -upstream http://127.0.0.1:8317 -listen 127.0.0.1:8318
```

Point your client's base URL at `http://127.0.0.1:8318`. A config file works too (every
field is optional):

```sh
keycordon serve -config keycordon.yaml
```

See [keycordon.example.yaml](keycordon.example.yaml) for every option and its default.

**Other commands**

```sh
keycordon scan FILE    # preview what a file would become (result to stdout, hits to stderr)
keycordon adapters     # list the loaded protocol adapters
keycordon version
```

**Health check**: `GET /_keycordon/healthz` returns the version, rules hash and master-key
fingerprint (not the key itself).

## Behaviour

| Situation | Handling |
|---|---|
| Unregistered path | Passed through untouched: body unread, headers unmodified |
| Compressed body (gzip / deflate / br / zstd) | Decoded, scanned, forwarded uncompressed; unknown encoding gets 415 |
| Malformed or too-deeply nested JSON | 400, not forwarded |
| Scan timeout or error | 503, **an unscanned request is never forwarded** |
| Restore error | Passed through unchanged |
| Reasoning content / signatures | Frozen on the request side, not restored on the response side, so signature checks still pass |
| WebSocket / Realtime | 501 by default, so the client falls back to HTTP; can be configured to pass through |
| Non-loopback listener without a credential | 401 |
| `mode: observe` | Logs findings without rewriting, for evaluating false positives before rollout |
| A single string over 256 KiB | Split into 64 KiB chunks with 8 KiB overlap and scanned in parallel; texts holding PEM-style blocks are not split |

### Endpoint coverage

27 declarative adapters covering OpenAI Chat / Completions / Responses / Codex, Anthropic
Messages, Gemini / Vertex / Gemini CLI, Ollama, plus embeddings, images, videos, audio,
moderations, rerank, LiteLLM decisions / systemone / extraction / OCR and Muse Code.
Full endpoint table in [docs/design.md](docs/design.md) appendix B.

**Deliberately unsupported**: all WebSocket upgrades and the Realtime HTTP control endpoints.
These return 501 / 426 rather than silently passing unscanned traffic, so clients fall back to HTTP.

To add or override an adapter, drop a YAML file in `~/.config/keycordon/protocols/`; the format
matches the [built-in adapters](internal/protocol/protocols/), and an identical ID overrides the
built-in one.

### Body size limits

Defaults are `max_body_bytes: 8 MiB` and `max_decoded_bytes: 16 MiB`; exceeding either returns **413**.
This is sized for a plain-text 2M-token context: JSON and dense code run about 4.8 bytes per token,
English about 4.0, Chinese about 1.5, so English, Chinese and ordinary code all fit within 8 MiB.

When to raise them:

| Symptom | Cause | Suggestion |
|---|---|---|
| 413 on requests with images | Models bill images per tile, so the body far exceeds the token count (a 4 MiB PNG is about 5.6 MiB of body) | `64MiB` / `128MiB` |
| 413 on 2M-token requests of pure JSON or dense code | These run about 4.8 bytes per token | `16MiB` / `32MiB` |
| 413 only on compressed requests | The decoded body exceeds the limit | Raise only `max_decoded_bytes`, to at least twice `max_body_bytes` |
| Placeholders still visible in a large response | Non-streaming responses above `max_response_bytes` are not restored | Raise `max_response_bytes` |

**Do the memory arithmetic first**: peak usage is roughly `max_decoded_bytes` × concurrency.
Going from 16 MiB to 128 MiB is 8×, taking 100 concurrent requests from 1.6 GiB to 12.8 GiB.
Constrain via the container memory limit rather than serialising requests. Derivation in
[docs/design.md](docs/design.md) §11.4.

## Logging

Every filtered request logs one `request filtered` line:

| Field | Meaning |
|---|---|
| `replaced` / `rules` | Replacements, grouped by rule ID (`known` means a match against the known-secret index) |
| `injected` / `inject` | Whether the placeholder notice was injected; `inject` gives the reason |
| `units` / `frozen` | Text units (counting both sides of an image separately) and memo hits |
| `deduplicated_units` / `deduplicated_bytes` | Duplicate JSON texts with the same detector prefix within this request; bytes exclude prefixes and chunk overlap |
| `long_encoded_runs` / `long_encoded_bytes` / `largest_encoded_run_bytes` | Count, total and maximum length of runs of at least 2,048 standard Base64 characters (including padding) in fresh detector units before chunking. Diagnostic only; not a reason to skip scanning. |
| `body_bytes` / `decoded_bytes` | Request size before / after decompression |
| `binary_units_skipped` / `binary_bytes_skipped` | Number and encoded size of binary segments skipped in JSON |
| `chunks` / `scan_bytes` | Planned detector fragments and bytes including context, overlaps and full passes, not completed work on timeout |
| `largest_unit_bytes` / `largest_unit_path` | Largest uncached detector unit and fixed field category; unknown fields are `other` |
| `scan_timeout_ms` | Configured scan deadline in milliseconds |
| `read_ms` / `scan_ms` | Time to read and decode / time to detect and rewrite |

Failed scans also log sizes, counts and timings, not the raw path, request content or custom JSON field names.
The bundled `bare-random-token` heuristic considers 16–256 ASCII token characters plus up to two `=` signs. A single pass locates candidates, preserving the original expression's suffix matches on longer strings. This is not a universal key length limit: structured rules, decoding and known-value matching still see the full input. An arbitrary long opaque credential need not have a recognizable prefix; a suffix match alone does not mask the entire credential.
Standalone binary data URIs retain their existing handling. For a JSON string holding bare PNG base64
or text, Markdown or HTML containing `data:image/png;base64,`, the new fast path skips only validated
PNG segments of at least 4 KiB with no extra metadata and bounded decompression. Surrounding text is
still scanned. Other mixed formats and ambiguous segments follow the usual scan and can still time out.
This is not OCR.

`inject` takes one of: `added` (injected this request), `already_present` (the body already
contains `[keycordon/1]`), `server_state` (a Responses API continuation whose history already
holds it), `not_needed`, `disabled`, `no_target`, `no_place`, `empty_body`.

A request with `replaced: 0` logs at debug level; `already_present`, `server_state` and `no_place`
— the cases where the notice was wanted but not added — are raised to info, so investigating
`injected: false` needs no debug flag.

With `log.usage: true` each response logs one more line:

```json
{"msg":"upstream usage","caller":"ca1c2450e","adapter":"openai-chat","model":"gpt-4o",
 "input_tokens":2000,"cached_tokens":1920,"cache_miss":80,"output_tokens":51,"cache_hit":"96.000%"}
```

`cache_hit` keeps three decimals and is **truncated, never rounded**: 466432 of 466553 is 99.974%,
which rounding would print as `100.0%`. Only a complete hit prints `100%`. `cache_miss` is the
number of input tokens no cache served, so a rate can be checked against the raw counts.

Providers disagree on what `input_tokens` means, so it is normalised first: OpenAI and Gemini
already include the cached part; Anthropic's counts only the uncached part, so
`cache_read_input_tokens` and `cache_creation_input_tokens` are added in. Without that, a
well-cached Claude request would report 266666%.

## Environment variables

These are all application-specific runtime variables for `keycordon serve`. Non-empty limit and
log settings override YAML, which overrides the defaults below. Blank values are ignored. Invalid
limits prevent startup and identify the variable without printing its value. These settings do not
configure the embedded SDK or the native CLIProxyAPI plugin.

| Variable | YAML setting | Default | Meaning and examples |
|---|---|---|---|
| `KEYCORDON_SCAN_TIMEOUT` | `limits.scan_timeout` | `2s` | Positive Go duration for scanning and rewriting a request, e.g. `500ms`, `10s`, `1m`. Not an upstream timeout. |
| `KEYCORDON_MAX_BODY_BYTES` | `limits.max_body_bytes` | `8MiB` | Request body before decompression. Exceeding it returns HTTP 413. |
| `KEYCORDON_MAX_DECODED_BYTES` | `limits.max_decoded_bytes` | `16MiB` | Decoded request body, including uncompressed input. Exceeding it returns HTTP 413. |
| `KEYCORDON_MAX_RESPONSE_BYTES` | `limits.max_response_bytes` | `16MiB` | Buffer limit for non-streaming restoration. Larger responses pass through without restoration. |
| `KEYCORDON_MAX_JSON_DEPTH` | `limits.max_json_depth` | `128` | Maximum request JSON nesting depth. Integer of at least `8`. |
| `KEYCORDON_LOG_LEVEL` | `log.level` | `info` | `debug`, `info`, `warn` or `error`. Invalid levels fall back to `info`. |
| `KEYCORDON_LOG_USAGE` | `log.usage` | `false` | `1`, `true`, `yes` or `on` enable usage logging (case-insensitive); other non-empty values disable it. |
| `KEYCORDON_MASTER_KEY` | name set by `vault.master_key_env` | unset | Hex or Base64 encoding of at least 32 bytes. Required for `env` scope, overrides the key file in `file` scope, ignored in `process` scope. Inject securely; do not commit it. |

Byte limits accept positive whole bytes or `B`, `KiB`, `MiB`, `GiB` (case-insensitive).
`33554432` and `32MiB` are equivalent. Keep the decoded limit at least as high as the raw limit
to allow uncompressed requests of that size. Larger limits can increase memory use under load.

For `detector: context deadline exceeded` (HTTP 503), start by raising **only** the scan timeout.
Merge this into the existing Compose service and recreate the container with an updated image:

```yaml
environment:
  KEYCORDON_SCAN_TIMEOUT: "10s"
```

**cpa-gate integration only:** The bundled image also uses `KEYCORDON_UPSTREAM` (falls back to
`CPA_MANAGEMENT_URL`), `KEYCORDON_ENABLED` (portal integration), `KEYCORDON_URL` (client-facing
base URL) and `KEYCORDON_DEFAULT_ON` (`0`/`false`, `1`/`true` or `force`). Its entrypoint requires
`KEYCORDON_MASTER_KEY`. For standalone KeyCordon use `-upstream` or YAML `upstream` instead.

## Detection quality

`internal/detector/testdata/eval.json` is a regression corpus: each case is a text an agent would
send, with values that must be masked and values that must go as written. It currently holds
**41 cases at precision 1.000 / recall 1.000**, with a CI gate of 0.95 for both. Add a case first
when changing rules or filters.

End-to-end scenarios have been exercised against a real upstream (Xiaomi MiMo), including secrets
split across SSE events, restoration inside tool-call arguments, multi-turn prompt caching, stable
placeholders across restarts and isolation between 6 concurrent clients. See
[docs/design.md](docs/design.md) appendix A.

## Deployment

**Container** (about 24 MB, a single static binary, running as non-root uid 10001):

```sh
docker build -t keycordon:latest .
docker run -d -p 8318:8318 -v kcdata:/var/lib/keycordon \
  --add-host host.docker.internal:host-gateway \
  keycordon:latest serve -config /etc/keycordon/config.yaml \
    -upstream http://host.docker.internal:8317
```

The master key, upstream address, caller isolation, health checks and upgrade notes are covered
in [docker/README.md](docker/README.md).

**Release artifacts**:

| Trigger | Image | Binaries (package registry) |
|---|---|---|
| Push to the default branch | `nightly` + `sha-<short>` (Docker Hub only) | 7 platforms, directory `nightly` |
| `vX.Y.Z` tag | `<version>` + `<major.minor>` + `latest` (both registries) | 7 platforms, directory `<version>` |

Platforms: linux/amd64, linux/arm64, darwin/amd64, darwin/arm64, windows/amd64, windows/386,
windows/arm64. Tagging a release also triggers a rebuild of the cpa-gate integration image.
Details in [docker/README.md](docker/README.md).

## Development

```sh
go test ./...
go test -race ./...
./scripts/maintenance.sh     # check version baselines, run every assertion, print status
```

Releasing:

```sh
git tag -a vX.Y.Z -F <release notes>
git push origin vX.Y.Z
```

Once the binaries are uploaded, GitLab triggers the cpa-gate rebuild and the next plugin patch with the new SDK in parallel. Neither waits for the other. Both report their status to the release pipeline. See [release setup](docker/README.md).

### Maintenance cadence

Three external surfaces keep moving, and falling behind on any of them means "believing you are
protected when you are not": the betterleaks rule set, the AI endpoint list, and the changes in
comparable tools.

[docs/maintenance.md](docs/maintenance.md) is the full runbook: cadence, the exact commands, the
acceptance criteria, the review log, and the invariants that must be re-confirmed every time.

## Documentation

| Document | Contents |
|---|---|
| [docs/design.md](docs/design.md) | Full design: request pipeline, rule set, vault, prompt-cache reliability, performance budget, edge cases |
| [docs/maintenance.md](docs/maintenance.md) | Periodic review runbook and invariant list |
| [docs/magpie-review.md](docs/magpie-review.md) | Comparison with magpie, what was borrowed and what was not |
| [docker/README.md](docker/README.md) | Container deployment, CI variables, image tag policy |
| [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) | Third-party dependencies and their licences |

## Licence

[Apache License 2.0](LICENSE). Third-party licences are listed in
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). The name and marks are not granted with the
licence: Apache-2.0 section 6 does not convey trademark rights.
