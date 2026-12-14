# CipherBird Next.js example

Uses CipherBird from a **Next.js route handler** running on the Node runtime.
Native FFI cannot run in the browser or the Edge runtime, so all crypto happens
server-side; the client just POSTs to `/api/crypto`.

```
Browser (app/page.jsx, 'use client')
   |  POST /api/crypto  { op, text }
   v
Route handler (app/api/crypto/route.js, runtime = 'nodejs')
   |  the cipherbird npm package (imported at request time, never bundled)
   v
the engine the package bundles for this platform
```

## Run

```sh
cd bridge/bindings/nextjs
npm install
npm run dev            # http://localhost:3005
```

The example depends on the npm package `cipherbird` as
`file:../cipherbird-node`, and `.npmrc` sets `install-links=true`, so npm
installs a copy of the package exactly as the registry would (its published
files, its bundled engine and koffi) rather than a link. To use the
registry release instead, change the dependency to a version such as
`^1.7.1`. `CIPHERBIRD_LIBRARY=/abs/path` points the package at another engine
build.

## Endpoints (`POST /api/crypto`)

| `op` | Returns |
| --- | --- |
| `version` | native library version |
| `sha256` | SHA-256 of `text` |
| `molecular` | MolecularVault seal and open (passphrase) plus a hybrid-KEM post-quantum round trip |
| `evm` | Keccak-256 of `text` plus secp256k1 sign and ecrecover |

The package wraps the whole C ABI (see
[its README](../cipherbird-node/README.md)), so adding an operation is another
`case` in the route handler.

## Notes

- **Node runtime only.** The route sets `export const runtime = 'nodejs'`. FFI
  is not available on the Edge runtime.
- **Not bundled.** koffi (a native addon) and the Node binding are loaded at
  request time through a dynamic `import()` marked `webpackIgnore`, so Next's
  bundler leaves them alone.
- For deployment, depend on the published `cipherbird` npm package, which
  carries its prebuilt engine, instead of the sibling directory and a local
  build.
