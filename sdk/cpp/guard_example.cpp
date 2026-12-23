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

    // Upload server-only build data as a project File in the dashboard, then
    // fetch it here instead of compiling it into the installed EXE.
    authris_guard::Bytes core = guard.FeaturePack("core-v1.bin");
    std::printf("authorized; received %zu bytes of server feature data\n", core.size());

    if (guard.DriverRequired()) {
      authris_guard::Bytes driver = guard.FetchDriver();
      std::printf("received %zu encrypted-channel driver bytes\n", driver.size());
      // Hand `driver` to your existing in-memory mapper here. Do not write it
      // to disk if the product is designed for memory-only driver delivery.
    }

    guard.StartHeartbeat(std::chrono::minutes(2), [](const std::string& error) {
      std::fprintf(stderr, "authorization lost: %s\n", error.c_str());
      std::exit(2);
    });

    // Enable the real product only after this point.
    std::this_thread::sleep_for(std::chrono::seconds(1));
    return 0;
  } catch (const std::exception& err) {
    std::fprintf(stderr, "launch this app from Authris: %s\n", err.what());
    return 1;
  }
}
