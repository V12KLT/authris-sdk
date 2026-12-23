# Authris Guard SDK — installed EXE mode

Use this when an app should be installed and started as a normal
Windows-loaded EXE, while still failing closed when somebody copies it and
starts it outside Authris.

## What changes

1. Link `sdk/cpp/authris_guard.hpp` into the EXE before uploading it.
2. In Loader Studio, set the app Launch mode to **Installed EXE**.
3. Turn on **Require Guard SDK**. Runtime page encryption is not used in this
   mode because the file on disk must keep the exact registered build hash.
4. Upload the EXE. Uploads without the Guard SDK marker are rejected.
5. Move build-specific value out of the EXE when practical — offsets,
   decryption data, tables or other feature data — and upload it as a
   project File. Fetch it with `guard.FeaturePack("name")` after startup.

## Runtime flow

The loader verifies the license and device first. It downloads the exact
registered EXE inside the authenticated payload channel, verifies SHA-256,
installs that build under the user's local Authris app folder, and starts it
normally with a one-use, five-minute signed launch lease in its environment.

`Session::FromLoader` verifies the lease signature, current executable hash,
loader/app/project and device binding, then exchanges the lease for an
encrypted one-hour runtime session. Keep the returned session alive for the
process lifetime and run its heartbeat. On heartbeat failure, disable the
product and exit.

Feature packs and the optional Ion driver are encrypted to that individual
runtime session. They are not fetched with the raw license key.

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
