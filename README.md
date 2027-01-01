# file-registry-rs

Cycle-efficient on-chain file registry for [Realms](https://github.com/smart-social-contracts/realms),
written in Rust on top of [ic-certified-assets](https://github.com/smart-social-contracts/certified-assets).
It began as a port of the Python [file-registry](https://github.com/smart-social-contracts/file-registry)
and does not replace it: it lacks that one's approvals, package digests, quotas
and version history.

## Why

The original registry was Python on WASI (Basilisk). That meant:

- ~1.3 GB canister memory for ~176 MB of stored files (interpreter heap
  never shrinks) — high idle memory rent.
- `http_request` upgraded every HTTP GET to an **update call**, so every
  download paid consensus-priced execution.
- Hashing/base64 in interpreted Python cost billions of instructions per
  publish.

This implementation stores file bytes in the embedded `ic-certified-assets`
state machine, so:

- HTTP GETs are **certified query responses** — effectively free and served
  straight from the asset store with streaming for large files.
- Uploads and reads run at native Rust speed (a whole-file finalize completes
  in a single message; no incremental stepping needed).
- The canister WASM is ~370 KB gzipped instead of a multi-MB interpreter.

## Architecture

```
+--------------------------------------------------------+
| file_registry canister                                 |
|                                                        |
|  Compat JSON API (text -> text, same as Python)        |
|   store_file / store_file_chunk / finalize_* / ...     |
|   list_* / get_file* / latest_version / catalogs       |
|            |                                           |
|  Registry index (wrapper state, CBOR in stable memory) |
|   namespaces, per-file metadata, publisher ACL,        |
|   codex-curator gate, pending chunked uploads          |
|            |                                           |
|  ic-certified-assets state machine                     |
|   file bytes, certification tree, HTTP serving         |
+--------------------------------------------------------+
```

Asset keys mirror the HTTP layout: file `p` in namespace `ns` is stored at
`/{ns}/{p}`. JSON index assets are regenerated on every mutation so HTTP
reads never go stale:

- `GET /` — namespace listing
- `GET /api/extensions`, `GET /api/codices` — marketplace catalogs
- `GET /{namespace}` — file listing for one namespace
- `GET /{namespace}/{path}` — file content (certified, streamed, CORS)

## Compatibility notes

Interface and JSON shapes are those of the Python registry at the time of the
port, with these deliberate deviations:

- `finalize_chunked_file_step` completes the whole assembly in its first
  call and returns `done: true` immediately (pollers just observe instant
  completion). `batch_size` is accepted and ignored.
- The stored `sha256` is always computed on-chain from the uploaded bytes.
  If a caller passes `expected_sha256` and it does not match, finalize fails
  (the Python version stored the caller's value unverified).
- `get_file_chunk` allows up to 1 MiB per read (Python capped at 128 KiB);
  callers requesting less are unaffected.
- `http_request_update` is dropped: HTTP is served as certified queries, so
  no upgrade-to-update path exists anymore.
- An update from a caller who may not write anywhere is refused before it is
  accepted and without a JSON reply. So is such a caller's read sent as an
  update: send reads as queries, which stay open to everyone.

## Who may write

Controllers write in every namespace. A namespace's publishers
(`grant_publish`, `revoke_publish`, controller only) write and delete in it. A
new registry is closed: nobody else writes. An upgrade keeps the policy the
registry had, and `get_stats` reports it as `open_namespaces`.

A controller can let signed-in callers create namespaces:

```bash
dfx canister call file_registry set_namespace_policy '("{\"open\": true}")'
```

Then the first caller to write to a new namespace becomes its publisher, if no
other namespace or grant contains it or lies inside it. That includes a new
version of a package that somebody else publishes.
`{"open": false}` closes the registry again. The anonymous principal is never a
publisher.

For everyone, controllers included:

- a namespace or path has no empty, `.`, `..` or `<*>` part and no control
  character;
- a namespace does not start with `_` or `api/`, and is not `api`, `assistant`,
  `codex`, `ext` or `index.html`;
- no namespace contains another one, so every file belongs to exactly one.

A file stored before these checks stays readable; a controller removes it with
`delete_namespace`. Of two namespaces that already overlap, delete one, then
store the other's files again.

## Build

Requires Rust (`wasm32-unknown-unknown` target) and `ic-wasm`.

```bash
bash scripts/build.sh     # -> out/file_registry.wasm.gz
cargo test                # unit + API round-trip tests
```

## Deploy

```bash
dfx deploy file_registry            # local
```

## Test drive

```bash
dfx canister call file_registry store_file \
  '("{\"namespace\": \"wasm\", \"path\": \"hello.txt\", \"content_b64\": \"aGVsbG8=\"}")'
dfx canister call file_registry list_namespaces '()'
curl "http://$(dfx canister id file_registry).localhost:$(dfx info webserver-port)/wasm/hello.txt"
```
