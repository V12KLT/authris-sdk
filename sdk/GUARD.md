# Authris Guard SDK — installed EXE mode

Use this when an app should be installed and started as a normal
Windows-loaded EXE, while still failing closed when somebody copies it and
starts it outside Authris.

## What changes

1. Link `sdk/cpp/authris_guard.hpp` and `sdk/cpp/authris_runtime_pack.hpp`
   into the EXE before uploading it.
2. In Loader Studio, set the app Launch mode to **Installed EXE**.
3. Turn on **Require Guard SDK**. Runtime page encryption is not used in this
   mode because the file on disk must keep the exact registered build hash.
4. Upload the EXE. Uploads without the Guard SDK marker are rejected.
5. Move build-specific value out of the EXE when practical — offsets,
   decryption data, tables or other feature data — and upload it as a
   project File. Fetch raw data with `guard.FeaturePack("name")`, or fetch
   and install an AGRP runtime pack with `guard.LoadRuntimePack("name")`.

## Runtime flow

The loader verifies the license and device first. It downloads the exact
registered EXE inside the authenticated payload channel, verifies SHA-256,
installs that build under the user's local Authris app folder, and starts it
normally with a one-use, five-minute signed launch lease in its environment.

`Session::FromLoader` verifies the lease signature, current executable hash,
loader/app/project and device binding, then exchanges the lease for an
encrypted runtime session. The server asks for a heartbeat every 30 seconds;
each successful heartbeat slides the one-hour expiry forward, while 180
seconds without one makes the session stale server-side. Keep the returned
session alive for the process lifetime, run `StartHeartbeat`, and keep the
product gated on both `guard.Authorized()` and the runtime pack still being
loaded. When authorization becomes stale, the SDK clears the global runtime
pack; the application must stop its protected work and exit or relaunch.

Feature packs and the optional Ion driver are encrypted to that individual
runtime session. They are not fetched with the raw license key. A key that
stops passing the server database gate revokes the runtime session on the
next heartbeat, feature-pack or driver request.

## Runtime packs

An AGRP v1 runtime pack contains only numeric constant IDs/values and tiny
scalar cipher programs (`xor`, `add`, `sub`, `rotl`, `rotr`). It lets a
code generator leave every offset slot at zero and every cipher as a pack
interpreter call in the shipped EXE. Ion Priv's generator writes
`shared/game/server-pack/ion-core-v2.bin` plus a manifest whenever
`shared/tools/adapt_offsets.py` runs. Upload that exact `.bin` as a project
File named `ion-core-v2.bin` in the project linked to the Ion app. Re-upload
it whenever `shared/game/offsets.hpp` changes; the manifest's game build and
SHA-256 tell you which generated pack you have.

## Practical limits

The installed EXE is not uncrackable. A person who controls their PC can
copy, inspect and patch it. This design makes the copied file useless without
a fresh authorized launch *when the product depends on the runtime session
and keeps important build data server-side*. It does not make real-time
frame-by-frame game logic run on the server; keep latency-critical local code
local and move authorization, policy and valuable build data server-side.

## Driver delivery

`FetchDriver()` is intentionally restricted on the server to one configured
loader/app pair and one pinned driver SHA-256. In production the loader
service can fetch that driver from a private Authris project File over the
signed internal channel (`ION_DRIVER_FILE`), so the driver does not need to
be baked into the loader-service container. When that gate is not
configured, the endpoint refuses. The SDK returns decrypted driver bytes in
memory; the application supplies its existing mapper and decides whether it
maps them.
