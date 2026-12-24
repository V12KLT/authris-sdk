#pragma once
// Authris Guard runtime pack v1.
//
// A runtime pack is server-held build data delivered through
// Session::FeaturePack(). It contains numeric constants and tiny scalar
// cipher programs (xor/add/sub/rotate). Installed apps can generate their
// public offset API from pack IDs, keep every offset/cipher operand out of
// the shipped EXE, and clear the pack when authorization is lost.
//
// The feature-pack channel already encrypts and authenticates these bytes
// to one runtime session. This parser still treats the plaintext as hostile
// input: all lengths, IDs, widths, opcodes and rotate amounts are bounded.

#include <array>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace authris_guard {
namespace runtime_pack {

inline constexpr std::uint16_t kVersion = 1;
inline constexpr std::size_t kMaxPackBytes = 4u * 1024u * 1024u;
inline constexpr std::uint32_t kMaxConstants = 100000;
inline constexpr std::uint32_t kMaxCiphers = 10000;
inline constexpr std::uint16_t kMaxOpsPerCipher = 128;

enum class OpCode : std::uint8_t {
  Xor = 1,
  Add = 2,
  Sub = 3,
  RotL = 4,
  RotR = 5,
};

enum class CipherKind : std::uint8_t {
  Raw = 0,
  HiddenValue = 1,
};

struct Op {
  OpCode code = OpCode::Xor;
  std::uint8_t rotate = 0;
  std::uint64_t operand = 0;
};

struct Cipher {
  std::uint32_t id = 0;
  std::uint8_t width = 64;
  CipherKind kind = CipherKind::Raw;
  std::vector<Op> ops;
};

namespace detail {

inline std::uint16_t ReadU16(const std::uint8_t* p) {
  return static_cast<std::uint16_t>(p[0]) |
         (static_cast<std::uint16_t>(p[1]) << 8);
}

inline std::uint32_t ReadU32(const std::uint8_t* p) {
  return static_cast<std::uint32_t>(p[0]) |
         (static_cast<std::uint32_t>(p[1]) << 8) |
         (static_cast<std::uint32_t>(p[2]) << 16) |
         (static_cast<std::uint32_t>(p[3]) << 24);
}

inline std::uint64_t ReadU64(const std::uint8_t* p) {
  return static_cast<std::uint64_t>(ReadU32(p)) |
         (static_cast<std::uint64_t>(ReadU32(p + 4)) << 32);
}

inline std::uint64_t MaskForWidth(std::uint8_t width) {
  return width == 32 ? 0xffffffffULL : ~0ULL;
}

inline std::uint64_t RotL(std::uint64_t value, std::uint8_t width,
                          std::uint8_t amount) {
  const std::uint64_t mask = MaskForWidth(width);
  value &= mask;
  amount %= width;
  if (!amount) return value;
  return ((value << amount) | (value >> (width - amount))) & mask;
}

inline std::uint64_t RotR(std::uint64_t value, std::uint8_t width,
                          std::uint8_t amount) {
  const std::uint64_t mask = MaskForWidth(width);
  value &= mask;
  amount %= width;
  if (!amount) return value;
  return ((value >> amount) | (value << (width - amount))) & mask;
}

inline void WipeString(std::string& value) {
  if (!value.empty()) {
    std::memset(value.data(), 0, value.size());
    value.clear();
  }
}

} // namespace detail

class Pack {
 public:
  bool Load(const std::vector<std::uint8_t>& bytes, std::string& error) {
    error.clear();
    if (bytes.size() < 32 || bytes.size() > kMaxPackBytes) {
      error = "runtime pack has an invalid size";
      return false;
    }
    const std::uint8_t* data = bytes.data();
    if (std::memcmp(data, "AGRP", 4) != 0) {
      error = "runtime pack magic is invalid";
      return false;
    }
    const std::uint16_t version = detail::ReadU16(data + 4);
    const std::uint16_t header_len = detail::ReadU16(data + 6);
    const std::uint32_t constant_count = detail::ReadU32(data + 8);
    const std::uint32_t cipher_count = detail::ReadU32(data + 12);
    const std::uint32_t build_len = detail::ReadU32(data + 16);
    const std::uint32_t flags = detail::ReadU32(data + 20);
    const std::uint64_t schema_id = detail::ReadU64(data + 24);
    if (version != kVersion || header_len != 32 || flags != 0 || !schema_id ||
        constant_count > kMaxConstants || cipher_count > kMaxCiphers ||
        build_len > 256) {
      error = "runtime pack header is unsupported";
      return false;
    }

    std::size_t offset = header_len;
    auto need = [&](std::size_t size) {
      return offset <= bytes.size() && size <= bytes.size() - offset;
    };
    if (!need(build_len)) {
      error = "runtime pack build label is truncated";
      return false;
    }
    std::string build(reinterpret_cast<const char*>(data + offset), build_len);
    offset += build_len;

    std::unordered_map<std::uint32_t, std::uint64_t> constants;
    constants.reserve(constant_count);
    std::uint32_t previous_id = 0;
    for (std::uint32_t i = 0; i < constant_count; ++i) {
      if (!need(12)) {
        error = "runtime pack constants are truncated";
        return false;
      }
      const std::uint32_t id = detail::ReadU32(data + offset);
      const std::uint64_t value = detail::ReadU64(data + offset + 4);
      offset += 12;
      if (!id || id <= previous_id) {
        error = "runtime pack constant IDs are not increasing";
        return false;
      }
      previous_id = id;
      constants.emplace(id, value);
    }

    std::unordered_map<std::uint32_t, std::shared_ptr<const Cipher>> ciphers;
    ciphers.reserve(cipher_count);
    previous_id = 0;
    for (std::uint32_t i = 0; i < cipher_count; ++i) {
      if (!need(8)) {
        error = "runtime pack cipher header is truncated";
        return false;
      }
      auto cipher = std::make_shared<Cipher>();
      cipher->id = detail::ReadU32(data + offset);
      cipher->width = data[offset + 4];
      const std::uint8_t kind = data[offset + 5];
      const std::uint16_t op_count = detail::ReadU16(data + offset + 6);
      offset += 8;
      if (!cipher->id || cipher->id <= previous_id ||
          (cipher->width != 32 && cipher->width != 64) || kind > 1 ||
          !op_count || op_count > kMaxOpsPerCipher) {
        error = "runtime pack cipher header is invalid";
        return false;
      }
      cipher->kind = static_cast<CipherKind>(kind);
      previous_id = cipher->id;
      cipher->ops.reserve(op_count);
      for (std::uint16_t op_index = 0; op_index < op_count; ++op_index) {
        if (!need(16)) {
          error = "runtime pack cipher program is truncated";
          return false;
        }
        Op op;
        op.code = static_cast<OpCode>(data[offset]);
        op.rotate = data[offset + 1];
        op.operand = detail::ReadU64(data + offset + 8);
        offset += 16;
        if (op.code != OpCode::Xor && op.code != OpCode::Add &&
            op.code != OpCode::Sub && op.code != OpCode::RotL &&
            op.code != OpCode::RotR) {
          error = "runtime pack cipher opcode is invalid";
          return false;
        }
        if ((op.code == OpCode::RotL || op.code == OpCode::RotR) &&
            (!op.rotate || op.rotate >= cipher->width)) {
          error = "runtime pack cipher rotate is invalid";
          return false;
        }
        if (op.code != OpCode::RotL && op.code != OpCode::RotR && op.rotate) {
          error = "runtime pack cipher operand is invalid";
          return false;
        }
        cipher->ops.push_back(op);
      }
      ciphers.emplace(cipher->id, std::move(cipher));
    }
    if (offset != bytes.size()) {
      error = "runtime pack has trailing bytes";
      return false;
    }

    std::unique_lock<std::shared_mutex> lock(mutex_);
    constants_ = std::move(constants);
    ciphers_ = std::move(ciphers);
    build_ = std::move(build);
    schema_id_ = schema_id;
    loaded_ = true;
    return true;
  }

  void Clear() {
    std::unique_lock<std::shared_mutex> lock(mutex_);
    constants_.clear();
    ciphers_.clear();
    detail::WipeString(build_);
    schema_id_ = 0;
    loaded_ = false;
  }

  bool Loaded() const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    return loaded_;
  }

  std::string Build() const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    return build_;
  }

  std::uint64_t SchemaId() const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    return loaded_ ? schema_id_ : 0;
  }

  std::size_t ConstantCount() const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    return constants_.size();
  }

  std::size_t CipherCount() const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    return ciphers_.size();
  }

  bool Value(std::uint32_t id, std::uint64_t& value) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    const auto it = constants_.find(id);
    if (!loaded_ || it == constants_.end()) return false;
    value = it->second;
    return true;
  }

  std::uint64_t ValueOr(std::uint32_t id, std::uint64_t fallback = 0) const {
    std::uint64_t value = fallback;
    return Value(id, value) ? value : fallback;
  }

  std::uint64_t Run(std::uint32_t id, std::uint64_t input) const {
    std::shared_ptr<const Cipher> cipher;
    {
      std::shared_lock<std::shared_mutex> lock(mutex_);
      if (!loaded_) return 0;
      const auto it = ciphers_.find(id);
      if (it == ciphers_.end()) return 0;
      cipher = it->second;
    }
    const std::uint64_t mask = detail::MaskForWidth(cipher->width);
    std::uint64_t value = input & mask;
    for (const Op& op : cipher->ops) {
      switch (op.code) {
        case OpCode::Xor: value ^= op.operand; break;
        case OpCode::Add: value += op.operand; break;
        case OpCode::Sub: value -= op.operand; break;
        case OpCode::RotL: value = detail::RotL(value, cipher->width, op.rotate); break;
        case OpCode::RotR: value = detail::RotR(value, cipher->width, op.rotate); break;
      }
      value &= mask;
    }
    return value;
  }

  std::uint32_t Run32(std::uint32_t id, std::uint32_t input) const {
    return static_cast<std::uint32_t>(Run(id, input));
  }

 private:
  mutable std::shared_mutex mutex_;
  std::unordered_map<std::uint32_t, std::uint64_t> constants_;
  std::unordered_map<std::uint32_t, std::shared_ptr<const Cipher>> ciphers_;
  std::string build_;
  std::uint64_t schema_id_ = 0;
  bool loaded_ = false;
};

inline Pack& Global() {
  static Pack pack;
  return pack;
}

inline bool LoadGlobal(const std::vector<std::uint8_t>& bytes,
                       std::string& error) {
  return Global().Load(bytes, error);
}

inline void ClearGlobal() { Global().Clear(); }

} // namespace runtime_pack
} // namespace authris_guard
