#pragma once
//
// Authris Guard SDK v1 — installed-mode EXE protection.
//
// Build the EXE normally with this header linked in, create the Authris app
// in Installed EXE mode, and turn on "Require Guard SDK". The loader first
// authorizes the user/device, then launches the installed EXE with a
// short-lived signed launch lease in AUTHRIS_LAUNCH_LEASE. Call
// Session::FromLoader before enabling any protected feature. If the EXE is
// copied and started without a fresh loader lease, authorization fails.
//
// Move product data that makes the build useful — offsets, decryption
// material, feature tables and other build-specific constants — into an
// Authris project File and fetch it with FeaturePack(), or install an AGRP
// runtime pack with LoadRuntimePack(). Copy authris_runtime_pack.hpp next to
// this header. That file is returned encrypted to this individual runtime
// session. The SDK cannot stop a determined owner of the machine patching
// local code; its purpose is to keep the shipped EXE non-functional without
// a currently authorized session and its server-held runtime data.

#include "authv4.hpp"
#include "authris_runtime_pack.hpp"

#include <openssl/crypto.h>
#include <openssl/ecdh.h>
#include <openssl/rand.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <functional>
#include <map>
#include <thread>
#include <utility>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace authris_guard {

using Bytes = std::vector<unsigned char>;

// The dashboard upload validator looks for these exact bytes when an
// installed app has sdk_required=true. Force the bytes to survive an
// optimizing link; a plain unreferenced inline array can be discarded.
#if defined(_MSC_VER)
extern "C" __declspec(selectany) const char AuthrisGuardSdkMarker[] = "AUTHRIS-GUARD-SDK-V1";
#pragma comment(linker, "/INCLUDE:AuthrisGuardSdkMarker")
#elif defined(__GNUC__) || defined(__clang__)
inline const char AuthrisGuardSdkMarker[] __attribute__((used)) = "AUTHRIS-GUARD-SDK-V1";
#else
inline const char AuthrisGuardSdkMarker[] = "AUTHRIS-GUARD-SDK-V1";
#endif
inline const char* const kGuardSdkMarker = AuthrisGuardSdkMarker;

inline const char* Marker() { return AuthrisGuardSdkMarker; }

// Loader-service identity public key (X||Y, hex). Override it in Config if
// the loader identity is ever rotated to a different published key.
inline const char kDefaultLoaderIdentityPublicHex[] =
    "84f6a915bda4b9cfa1e455bd592258e3a735ef18044a17e15b7c80a9e4cdd74d"
    "c94de375297006437261ff9fc99b1995d35a11fa5347332904d54a5e82ac1267";

struct Config {
  // Usually leave empty: the loader passes its effective API base in
  // AUTHRIS_API_BASE.
  std::string loader_api_url;
  std::string loader_id;
  std::string app_id;
  std::string project_id;
  std::string loader_identity_public_hex = kDefaultLoaderIdentityPublicHex;
  // Optional test/integration overrides.
  std::string executable_path;
  std::string hwid;
  bool verify_server_responses = true;
};

struct GuardError : std::runtime_error {
  explicit GuardError(const std::string& message) : std::runtime_error(message) {}
};

namespace detail {

inline std::string env_value(const char* name) {
  const char* value = std::getenv(name);
  return value ? value : "";
}

// Elevation fallback: an elevated child started via ShellExecuteEx/runas
// from a non-elevated loader does not reliably inherit custom env vars,
// so the loader also passes the lease as --authris-launch-lease=<lease>.
inline std::string lease_from_command_line() {
#ifdef _WIN32
  const char* cmd = GetCommandLineA();
  if (!cmd) return "";
  static const char kMarker[] = "--authris-launch-lease=";
  const char* hit = std::strstr(cmd, kMarker);
  if (!hit) return "";
  hit += sizeof(kMarker) - 1;
  const char* end = hit;
  while (*end && *end != ' ' && *end != '\t' && *end != '"' && *end != '\r' &&
         *end != '\n') {
    ++end;
  }
  return end > hit ? std::string(hit, end) : std::string();
#else
  return "";
#endif
}

inline std::string trim_trailing_slash(std::string value) {
  while (!value.empty() && value.back() == '/') value.pop_back();
  return value;
}

inline std::string lower(std::string value) {
  for (char& c : value) {
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  }
  return value;
}

inline int b64url_value(char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '-') return 62;
  if (c == '_') return 63;
  if (c == '=') return -2;
  return -1;
}

inline Bytes base64url_decode(const std::string& text) {
  Bytes out;
  int value = 0, bits = 0;
  for (char c : text) {
    int d = b64url_value(c);
    if (d == -2) break;
    if (d < 0) throw GuardError("Invalid base64url data");
    value = (value << 6) | d;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<unsigned char>(value >> bits));
      value &= (1 << bits) - 1;
    }
  }
  return out;
}

inline std::string current_executable_path(const Config& cfg) {
  if (!cfg.executable_path.empty()) return cfg.executable_path;
#ifdef _WIN32
  char path[32768]{};
  DWORD n = GetModuleFileNameA(nullptr, path, static_cast<DWORD>(sizeof(path)));
  if (n > 0 && n < sizeof(path)) return std::string(path, n);
#endif
  throw GuardError("Could not determine current executable path");
}

inline std::string sha256_hex(const Bytes& bytes) {
  unsigned char digest[32]{};
  SHA256(bytes.data(), bytes.size(), digest);
  return authv4::hex_encode(digest, sizeof(digest));
}

inline std::string sha256_hex(const std::string& text) {
  unsigned char digest[32]{};
  SHA256(reinterpret_cast<const unsigned char*>(text.data()), text.size(), digest);
  return authv4::hex_encode(digest, sizeof(digest));
}

struct HttpResponse {
  long status = 0;
  std::string body;
  std::map<std::string, std::string> headers;
};

inline size_t write_body(char* data, size_t size, size_t count, void* out) {
  static_cast<std::string*>(out)->append(data, size * count);
  return size * count;
}

inline size_t write_header(char* data, size_t size, size_t count, void* out) {
  std::string line(data, size * count);
  auto colon = line.find(':');
  if (colon != std::string::npos) {
    std::string key = lower(line.substr(0, colon));
    std::string value = line.substr(colon + 1);
    size_t b = value.find_first_not_of(" \t\r\n");
    size_t e = value.find_last_not_of(" \t\r\n");
    value = b == std::string::npos ? "" : value.substr(b, e - b + 1);
    (*static_cast<std::map<std::string, std::string>*>(out))[key] = value;
  }
  return size * count;
}

inline std::string new_nonce() {
  unsigned char raw[16]{};
  if (RAND_bytes(raw, static_cast<int>(sizeof(raw))) != 1) {
    throw GuardError("Random generation failed");
  }
  return authv4::hex_encode(raw, sizeof(raw));
}

inline Bytes aes_gcm_decrypt(const Bytes& key, const Bytes& data,
                             const std::string& aad) {
  if (key.size() != 32 || data.size() < 12 + 16) {
    throw GuardError("Encrypted response is too short");
  }
  const unsigned char* nonce = data.data();
  const unsigned char* cipher = data.data() + 12;
  size_t cipher_len = data.size() - 12 - 16;
  const unsigned char* tag = data.data() + data.size() - 16;
  Bytes plain(cipher_len);
  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  int len = 0;
  bool ok = ctx &&
      EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
      EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
      EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce) == 1;
  if (ok && !aad.empty()) {
    ok = EVP_DecryptUpdate(ctx, nullptr, &len,
                           reinterpret_cast<const unsigned char*>(aad.data()),
                           static_cast<int>(aad.size())) == 1;
  }
  if (ok) {
    ok = EVP_DecryptUpdate(ctx, plain.data(), &len, cipher,
                           static_cast<int>(cipher_len)) == 1;
  }
  if (ok) {
    int final_len = 0;
    ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16,
                             const_cast<unsigned char*>(tag)) == 1 &&
         EVP_DecryptFinal_ex(ctx, plain.data() + len, &final_len) == 1;
  }
  EVP_CIPHER_CTX_free(ctx);
  if (!ok) throw GuardError("Encrypted response verification failed");
  return plain;
}

struct LeaseClaims {
  std::string loader_id;
  std::string app_id;
  std::string project_id;
  std::string hwid;
  std::string build_sha256;
  long long exp = 0;
};

inline LeaseClaims parse_and_verify_lease(const std::string& token,
                                          const Config& cfg,
                                          const std::string& build_sha256) {
  auto dot = token.find('.');
  if (dot == std::string::npos || token.find('.', dot + 1) != std::string::npos) {
    throw GuardError("Launch lease is malformed");
  }
  std::string claims_part = token.substr(0, dot);
  Bytes signature = authv4::base64_decode(token.substr(dot + 1));
  if (signature.size() != 64) throw GuardError("Launch lease signature is invalid");
  std::string signed_text = "AUTHRIS-LAUNCH-v1\n" + claims_part;
  if (!authv4::verify_signature(cfg.loader_identity_public_hex, signed_text,
                                authv4::hex_encode(signature.data(), signature.size()))) {
    throw GuardError("Launch lease signature mismatch");
  }
  Bytes claims_bytes = base64url_decode(claims_part);
  authv4::Json claims = authv4::Json::parse(
      std::string(claims_bytes.begin(), claims_bytes.end()));
  LeaseClaims out;
  out.loader_id = claims.get_str("loader_id");
  out.app_id = claims.get_str("app_id");
  out.project_id = claims.get_str("project_id");
  out.hwid = claims.get_str("hwid");
  out.build_sha256 = lower(claims.get_str("build_sha256"));
  out.exp = claims.get_num("exp");
  if (claims.get_num("v") != 1 || claims.get_str("typ") != "authris-launch" ||
      out.loader_id != cfg.loader_id || out.app_id != cfg.app_id ||
      out.project_id != cfg.project_id || out.build_sha256 != build_sha256 ||
      out.exp <= static_cast<long long>(std::time(nullptr))) {
    throw GuardError("Launch lease does not match this application");
  }
  return out;
}

struct EcKeyPair {
  EC_KEY* key = nullptr;
  std::array<unsigned char, 64> public_xy{};

  EcKeyPair() {
    key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    if (!key || EC_KEY_generate_key(key) != 1) {
      EC_KEY_free(key);
      key = nullptr;
      throw GuardError("P-256 key generation failed");
    }
    const EC_GROUP* group = EC_KEY_get0_group(key);
    const EC_POINT* point = EC_KEY_get0_public_key(key);
    BIGNUM* x = BN_new();
    BIGNUM* y = BN_new();
    bool ok = x && y &&
        EC_POINT_get_affine_coordinates_GFp(group, point, x, y, nullptr) == 1 &&
        BN_bn2binpad(x, public_xy.data(), 32) == 32 &&
        BN_bn2binpad(y, public_xy.data() + 32, 32) == 32;
    BN_free(x);
    BN_free(y);
    if (!ok) {
      EC_KEY_free(key);
      key = nullptr;
      throw GuardError("P-256 public key export failed");
    }
  }
  ~EcKeyPair() { EC_KEY_free(key); }
  EcKeyPair(const EcKeyPair&) = delete;
  EcKeyPair& operator=(const EcKeyPair&) = delete;

  std::string public_b64() const {
    static const char* table =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    for (size_t i = 0; i < public_xy.size(); i += 3) {
      unsigned a = public_xy[i];
      unsigned b = i + 1 < public_xy.size() ? public_xy[i + 1] : 0;
      unsigned c = i + 2 < public_xy.size() ? public_xy[i + 2] : 0;
      out += table[a >> 2];
      out += table[((a & 3) << 4) | (b >> 4)];
      out += i + 1 < public_xy.size() ? table[((b & 15) << 2) | (c >> 6)] : '=';
      out += i + 2 < public_xy.size() ? table[c & 63] : '=';
    }
    return out;
  }

  Bytes derive_wrap_key(const Bytes& server_xy, const Config& cfg) const {
    if (server_xy.size() != 64) throw GuardError("Invalid server ephemeral key");
    const EC_GROUP* group = EC_KEY_get0_group(key);
    EC_POINT* peer = EC_POINT_new(group);
    BIGNUM* x = BN_bin2bn(server_xy.data(), 32, nullptr);
    BIGNUM* y = BN_bin2bn(server_xy.data() + 32, 32, nullptr);
    Bytes shared(32);
    int n = 0;
    if (peer && x && y &&
        EC_POINT_set_affine_coordinates_GFp(group, peer, x, y, nullptr) == 1) {
      n = ECDH_compute_key(shared.data(), shared.size(), peer, key, nullptr);
    }
    BN_free(x);
    BN_free(y);
    EC_POINT_free(peer);
    if (n != 32) throw GuardError("ECDH key agreement failed");

    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    const char* label = "AUTHRIS-WRAP-v2\n";
    SHA256_Update(&ctx, label, std::strlen(label));
    SHA256_Update(&ctx, shared.data(), shared.size());
    SHA256_Update(&ctx, public_xy.data(), public_xy.size());
    SHA256_Update(&ctx, server_xy.data(), server_xy.size());
    SHA256_Update(&ctx, cfg.loader_id.data(), cfg.loader_id.size());
    SHA256_Update(&ctx, "\n", 1);
    SHA256_Update(&ctx, cfg.app_id.data(), cfg.app_id.size());
    Bytes wrap(32);
    SHA256_Final(wrap.data(), &ctx);
    OPENSSL_cleanse(shared.data(), shared.size());
    return wrap;
  }
};

} // namespace detail

class Session {
 public:
  static Session FromLoader(Config cfg) {
    (void)Marker();
    if (cfg.loader_id.empty()) cfg.loader_id = detail::env_value("AUTHRIS_LOADER_ID");
    if (cfg.app_id.empty()) cfg.app_id = detail::env_value("AUTHRIS_APP_ID");
    if (cfg.loader_api_url.empty()) cfg.loader_api_url = detail::env_value("AUTHRIS_API_BASE");
    if (cfg.loader_api_url.empty()) cfg.loader_api_url = "https://authris-loader-production.up.railway.app";
    cfg.loader_api_url = detail::trim_trailing_slash(cfg.loader_api_url);
    if (cfg.loader_id.empty() || cfg.app_id.empty() || cfg.project_id.empty() ||
        cfg.loader_identity_public_hex.size() != 128) {
      throw GuardError("Guard Config is incomplete");
    }

    std::string lease = detail::env_value("AUTHRIS_LAUNCH_LEASE");
    if (lease.empty()) lease = detail::lease_from_command_line();
    if (lease.empty()) throw GuardError("This app must be launched by Authris");

    std::string build_sha256;
    try {
      build_sha256 = detail::lower(authv4::sha256_file(detail::current_executable_path(cfg)));
    } catch (const std::exception& e) {
      throw GuardError(e.what());
    }
    detail::LeaseClaims claims = detail::parse_and_verify_lease(lease, cfg, build_sha256);
    std::string hwid = !cfg.hwid.empty() ? cfg.hwid : detail::env_value("AUTHRIS_HWID");
    if (hwid.empty()) hwid = claims.hwid;
    if (hwid != claims.hwid) throw GuardError("Launch lease device mismatch");

    Session session;
    session.cfg_ = cfg;
    session.build_sha256_ = build_sha256;

    detail::EcKeyPair ephemeral;
    authv4::JsonBuilder payload;
    payload.add_str("lease", lease);
    payload.add_str("client_pub", ephemeral.public_b64());
    payload.add_str("build_sha256", build_sha256);
    payload.add_str("hwid", hwid);
    authv4::Json result = session.request_json("/v1/sdk/exchange", payload.str(), "");
    if (!result.get_bool("ok")) throw GuardError("SDK launch exchange failed");

    Bytes server_xy = authv4::base64_decode(result.get_str("server_pub"));
    Bytes wrapped = authv4::base64_decode(result.get_str("session_key_wrapped"));
    if (result.get_str("loader_id") != cfg.loader_id ||
        result.get_str("app_id") != cfg.app_id ||
        result.get_str("project_id") != cfg.project_id ||
        !result.get_bool("wrap_v2")) {
      throw GuardError("SDK session context mismatch");
    }
    Bytes wrap_key = ephemeral.derive_wrap_key(server_xy, cfg);
    session.session_key_ = detail::aes_gcm_decrypt(wrap_key, wrapped, "");
    OPENSSL_cleanse(wrap_key.data(), wrap_key.size());
    if (session.session_key_.size() != 32) throw GuardError("Invalid SDK session key");
    session.runtime_token_ = result.get_str("runtime_token");
    session.expires_in_ = result.get_num("expires_in");
    session.heartbeat_interval_ = result.get_num("heartbeat_interval");
    if (session.heartbeat_interval_ < 5 || session.heartbeat_interval_ > 300) {
      session.heartbeat_interval_ = 30;
    }
    session.idle_timeout_ = result.get_num("idle_timeout");
    if (session.idle_timeout_ < session.heartbeat_interval_ || session.idle_timeout_ > 3600) {
      session.idle_timeout_ = 180;
    }
    session.driver_required_ = result.get_bool("driver_required");
    session.last_authorized_ms_.store(MonotonicMs());
    if (session.runtime_token_.size() != 64) throw GuardError("Invalid SDK runtime token");
    return session;
  }

  ~Session() { Shutdown(); }

  Session(Session&& other) noexcept { MoveFrom(other); }
  Session& operator=(Session&& other) noexcept {
    if (this != &other) {
      Shutdown();
      MoveFrom(other);
    }
    return *this;
  }
  Session(const Session&) = delete;
  Session& operator=(const Session&) = delete;

  void Shutdown() {
    stop_heartbeat_ = true;
    if (heartbeat_thread_.joinable()) heartbeat_thread_.join();
    if (!runtime_token_.empty() || !session_key_.empty()) {
      runtime_pack::ClearGlobal();
    }
    if (!session_key_.empty()) OPENSSL_cleanse(session_key_.data(), session_key_.size());
    if (!runtime_token_.empty()) OPENSSL_cleanse(runtime_token_.data(), runtime_token_.size());
    session_key_.clear();
    runtime_token_.clear();
    last_authorized_ms_.store(0);
  }

  bool DriverRequired() const { return driver_required_; }
  long long ExpiresIn() const { return expires_in_; }
  long long HeartbeatInterval() const { return heartbeat_interval_; }
  long long IdleTimeout() const { return idle_timeout_; }

  // True only while exchange/heartbeat evidence is fresh. Gate every
  // protected feature on this (or RequireAuthorized), not merely on a
  // successful process start.
  bool Authorized() const {
    if (runtime_token_.size() != 64 || session_key_.size() != 32) return false;
    const long long last = last_authorized_ms_.load();
    if (!last) return false;
    long long grace = heartbeat_interval_ * 4;
    if (grace < 90) grace = 90;
    if (grace > idle_timeout_) grace = idle_timeout_;
    return MonotonicMs() - last <= grace * 1000;
  }

  void RequireAuthorized() const {
    if (!Authorized()) throw GuardError("SDK authorization is no longer fresh");
  }

  void Heartbeat() {
    if (runtime_token_.size() != 64) throw GuardError("SDK session is not authorized");
    authv4::JsonBuilder payload;
    payload.add_str("build_sha256", build_sha256_);
    authv4::Json result = request_json("/v1/sdk/heartbeat", payload.str(), runtime_token_);
    if (!result.get_bool("ok")) throw GuardError("SDK heartbeat failed");
    if (result.get_num("expires_in") > 0) expires_in_ = result.get_num("expires_in");
    if (result.get_num("heartbeat_interval") >= 5 && result.get_num("heartbeat_interval") <= 300) {
      heartbeat_interval_ = result.get_num("heartbeat_interval");
    }
    if (result.get_num("idle_timeout") >= heartbeat_interval_ && result.get_num("idle_timeout") <= 3600) {
      idle_timeout_ = result.get_num("idle_timeout");
    }
    last_authorized_ms_.store(MonotonicMs());
  }

  void StartHeartbeat(std::function<void(const std::string&)> on_failure) {
    StartHeartbeat(std::chrono::seconds(heartbeat_interval_), std::move(on_failure));
  }

  void StartHeartbeat(std::chrono::seconds interval,
                      std::function<void(const std::string&)> on_failure) {
    if (heartbeat_thread_.joinable()) return;
    if (interval.count() < 5) interval = std::chrono::seconds(5);
    stop_heartbeat_ = false;
    heartbeat_thread_ = std::thread([this, interval, on_failure]() {
      std::string last_error = "SDK heartbeat failed";
      while (!stop_heartbeat_) {
        for (auto waited = std::chrono::milliseconds(0);
             waited < interval && !stop_heartbeat_; waited += std::chrono::milliseconds(100)) {
          std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        if (stop_heartbeat_) break;
        try {
          Heartbeat();
        } catch (const std::exception& e) {
          last_error = e.what();
          if (!Authorized()) {
            runtime_pack::ClearGlobal();
            if (on_failure) on_failure(last_error);
            break;
          }
        }
      }
    });
  }

  Bytes FeaturePack(const std::string& name) {
    RequireAuthorized();
    std::string expected_sha;
    Bytes body = request_binary("/v1/sdk/feature-pack",
                                 "{\"name\":\"" + authv4::json_escape(name) + "\"}",
                                 runtime_token_, &expected_sha);
    std::string aad = "AUTHRIS-FEATURE-v1\n" + cfg_.loader_id + "\n" + cfg_.app_id +
                      "\n" + name + "\n" + expected_sha;
    Bytes plain = detail::aes_gcm_decrypt(session_key_, body, aad);
    if (detail::sha256_hex(plain) != expected_sha) {
      throw GuardError("Feature pack hash mismatch");
    }
    return plain;
  }

  // Fetch and install server-held constants/cipher programs. Without this
  // pack, generated server-backed offsets remain zero and ciphers return 0.
  const runtime_pack::Pack& LoadRuntimePack(const std::string& name) {
    Bytes plain = FeaturePack(name);
    std::string error;
    if (!runtime_pack::LoadGlobal(plain, error)) {
      runtime_pack::ClearGlobal();
      throw GuardError("Runtime pack rejected: " + error);
    }
    if (!plain.empty()) OPENSSL_cleanse(plain.data(), plain.size());
    return runtime_pack::Global();
  }

  // Ion-only server gate: this throws unless the launch lease came from the
  // configured Ion loader/app and the server has the matching driver build.
  Bytes FetchDriver() {
    RequireAuthorized();
    std::string expected_sha;
    Bytes body = request_binary("/v1/sdk/driver", "{}", runtime_token_, &expected_sha);
    std::string aad = "AUTHRIS-DRIVER-v1\n" + cfg_.loader_id + "\n" + cfg_.app_id +
                      "\n" + expected_sha;
    Bytes plain = detail::aes_gcm_decrypt(session_key_, body, aad);
    if (detail::sha256_hex(plain) != expected_sha) {
      throw GuardError("Driver hash mismatch");
    }
    return plain;
  }

 private:
  Session() = default;

  static long long MonotonicMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
  }

  void MoveFrom(Session& other) noexcept {
    cfg_ = std::move(other.cfg_);
    runtime_token_ = std::move(other.runtime_token_);
    session_key_ = std::move(other.session_key_);
    build_sha256_ = std::move(other.build_sha256_);
    expires_in_ = other.expires_in_;
    heartbeat_interval_ = other.heartbeat_interval_;
    idle_timeout_ = other.idle_timeout_;
    driver_required_ = other.driver_required_;
    last_authorized_ms_.store(other.last_authorized_ms_.load());
    stop_heartbeat_ = other.stop_heartbeat_.load();
    other.expires_in_ = 0;
    other.driver_required_ = false;
    other.last_authorized_ms_.store(0);
  }

  detail::HttpResponse request_raw(const std::string& path,
                                   const std::string& body,
                                   const std::string& bearer,
                                   bool signed_json) {
    detail::HttpResponse response;
    CURL* curl = curl_easy_init();
    if (!curl) throw GuardError("curl init failed");
    struct curl_slist* headers = nullptr;
    headers = curl_slist_append(headers, "Content-Type: application/json");
    std::string auth;
    if (!bearer.empty()) {
      auth = "Authorization: Bearer " + bearer;
      headers = curl_slist_append(headers, auth.c_str());
    }
    std::string nonce;
    std::string nonce_header;
    if (signed_json) {
      nonce = detail::new_nonce();
      nonce_header = "X-Authris-Nonce: " + nonce;
      headers = curl_slist_append(headers, nonce_header.c_str());
    }
    std::string url = cfg_.loader_api_url + path;
    char errbuf[CURL_ERROR_SIZE]{};
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.c_str());
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, detail::write_body);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response.body);
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, detail::write_header);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &response.headers);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 60L);
    curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, errbuf);
    curl_easy_setopt(curl, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);
    CURLcode code = curl_easy_perform(curl);
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &response.status);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    if (code != CURLE_OK) {
      throw GuardError(std::string("Authris request failed: ") + curl_easy_strerror(code) +
                       (errbuf[0] ? std::string(" (") + errbuf + ")" : ""));
    }
    if (response.status != 200) {
      std::string message = "Authris request failed: HTTP " + std::to_string(response.status);
      try {
        authv4::Json json = authv4::Json::parse(response.body);
        std::string server_error = json.get_str("error");
        if (!server_error.empty()) message += ": " + server_error;
      } catch (...) {
      }
      throw GuardError(message);
    }
    if (signed_json && cfg_.verify_server_responses) {
      auto sig = response.headers.find("x-authris-sig");
      if (sig == response.headers.end()) throw GuardError("Missing Authris response signature");
      Bytes sig_bytes = authv4::base64_decode(sig->second);
      std::string signed_text = "AUTHRIS-RESP-v1\nPOST " + path + "\n" + nonce + "\n" +
          std::to_string(response.status) + "\n" + detail::sha256_hex(response.body);
      if (sig_bytes.size() != 64 ||
          !authv4::verify_signature(cfg_.loader_identity_public_hex, signed_text,
                                    authv4::hex_encode(sig_bytes.data(), sig_bytes.size()))) {
        throw GuardError("Authris response signature mismatch");
      }
    }
    return response;
  }

  authv4::Json request_json(const std::string& path, const std::string& body,
                            const std::string& bearer) {
    detail::HttpResponse response = request_raw(path, body, bearer, true);
    return authv4::Json::parse(response.body);
  }

  Bytes request_binary(const std::string& path, const std::string& body,
                       const std::string& bearer, std::string* sha256_out) {
    detail::HttpResponse response = request_raw(path, body, bearer, false);
    auto sha = response.headers.find("x-sha256");
    if (sha == response.headers.end() || sha->second.size() != 64) {
      throw GuardError("Missing encrypted response hash");
    }
    *sha256_out = detail::lower(sha->second);
    return Bytes(response.body.begin(), response.body.end());
  }

  Config cfg_;
  std::string runtime_token_;
  Bytes session_key_;
  std::string build_sha256_;
  long long expires_in_ = 0;
  long long heartbeat_interval_ = 30;
  long long idle_timeout_ = 180;
  bool driver_required_ = false;
  std::atomic<long long> last_authorized_ms_{0};
  std::atomic<bool> stop_heartbeat_{true};
  std::thread heartbeat_thread_;
};

} // namespace authris_guard
