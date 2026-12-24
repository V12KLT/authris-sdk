#include "authris_guard.hpp"

#include <chrono>
#include <cstdio>
#include <thread>

int main() {
  authris_guard::Config cfg;
  cfg.loader_id = "PASTE_LOADER_ID";
  cfg.app_id = "PASTE_APP_ID";
  cfg.project_id = "PASTE_PROJECT_ID";

  try {
    auto guard = authris_guard::Session::FromLoader(cfg);

    // Upload the AGRP runtime pack as a project File in the dashboard. It
    // carries the offsets/constants and scalar cipher programs that used to
    // be compiled into the EXE; generated server-backed code stays at zero
    // until this succeeds.
    const authris_guard::runtime_pack::Pack& pack =
        guard.LoadRuntimePack("core-v2.bin");
    std::printf("authorized; runtime pack build=%s constants=%zu ciphers=%zu\n",
                pack.Build().c_str(), pack.ConstantCount(), pack.CipherCount());

    if (guard.DriverRequired()) {
      authris_guard::Bytes driver = guard.FetchDriver();
      std::printf("received %zu encrypted-channel driver bytes\n", driver.size());
      // Hand `driver` to your existing in-memory mapper here. Do not write it
      // to disk if the product is designed for memory-only driver delivery.
    }

    guard.StartHeartbeat([](const std::string& error) {
      std::fprintf(stderr, "authorization lost: %s\n", error.c_str());
    });

    // Enable the real product only after this point, and keep checking both
    // gates in the product loop. Heartbeat failure clears the runtime pack.
    while (guard.Authorized() && authris_guard::runtime_pack::Global().Loaded()) {
      std::this_thread::sleep_for(std::chrono::seconds(1));
      break; // Replace this demo break with the real product loop.
    }
    if (!guard.Authorized()) return 2;
    return 0;
  } catch (const std::exception& err) {
    std::fprintf(stderr, "launch this app from Authris: %s\n", err.what());
    return 1;
  }
}
