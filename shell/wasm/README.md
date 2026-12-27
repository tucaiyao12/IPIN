# IPIN WASM sandbox (zero install, PARTIAL)

The real IPIN core — identity, signed protocol frames, classification,
store/index — compiled to WebAssembly, with a single-page browser
sandbox. Zero install: open the page, watch the behavior, close it.

Sandbox only: everything runs in page memory. No files are read,
nothing is sent anywhere, and the "HQ" in step 4 is simulated in
memory. It does not join a real network and holds no real device data.

## Files

- `index.html` — single-page sandbox (identity / frame + tamper /
  classify / simulated register-report-heartbeat-search)
- `ipin.wasm` — compiled core + glue (see evidence log for size)
- `ipin_wasm.c` — glue + minimal libc shims; ABI: write input at
  `in_ptr()`, call, read returned byte count at `out_ptr()`
- `include/string.h` — declarations for the `-nostdlib` build
- `build.sh` — rebuild (clang `--target=wasm32`, no Emscripten needed)
- `test.mjs` — Node verification of the wasm module: `node test.mjs`

## Run locally

```sh
cd shell/wasm
python3 -m http.server 8000
# open http://127.0.0.1:8000/
```

(A static file server is needed because browsers block `fetch()` of
`.wasm` from `file://` pages. Any static host works the same way.)

## Status

PARTIAL. Verified: wasm module behavior under Node, page script under
a DOM stub fetching over local HTTP. Not verified: real-browser
rendering/clicks, mobile browsers, public hosting. Not published.
