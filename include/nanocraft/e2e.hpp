// SPDX-License-Identifier: Apache-2.0
// nanocraft/e2e.hpp — zero-allocation AUTOSAR E2E payload protection, custom CRC trailers, and
// E2E fault injection for nanocraft frame templates.
//
// Built on <nanom/layout/e2e.hpp> and <nanom/checksum.hpp>; plugs into frame_template::prepare()
// and commit() with zero overhead on non-E2E templates.
//
//   nanocraft::e2e_protector prot({.prof = nanom::layout::e2e::profile::p05, .data_id = 0x1234});
//   std::size_t n = prot.write(tmpl, dst, payload);      // prepare -> E2E protect -> commit (L4 csum)
//   prot.inject({.bad_crc = true, .period = 10});        // flip E2E CRC every 10th frame
#ifndef NANOCRAFT_E2E_HPP_INCLUDED
#define NANOCRAFT_E2E_HPP_INCLUDED

#include <nanom/checksum.hpp>
#include <nanom/layout/e2e.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>

namespace nanocraft {

/// Fault policy for AUTOSAR E2E payloads.
struct e2e_faults {
  bool bad_crc = false;         ///< corrupt the E2E CRC byte(s) after computing a valid E2E header
  bool repeat_counter = false;  ///< reuse the previous counter value instead of advancing
  bool skip_counter = false;    ///< advance the counter by an extra step (simulate dropped frame)
  std::uint32_t period = 1;     ///< inject every Nth frame (1 = every frame)
};

/// Zero-allocation AUTOSAR E2E protector with optional fault injection.
class e2e_protector {
 public:
  using config = nanom::layout::e2e::config;
  using profile = nanom::layout::e2e::profile;

  explicit e2e_protector(config cfg) noexcept : cfg_(cfg) {}

  void inject(e2e_faults f) noexcept {
    faults_ = f;
    faults_.period = f.period ? f.period : 1;
    fault_tick_ = 0;
  }
  void clear_faults() noexcept { faults_ = {}; }

  const config& cfg() const noexcept { return cfg_; }
  std::uint32_t counter() const noexcept { return counter_; }
  void reset(std::uint32_t next_counter = 0) noexcept {
    counter_ = next_counter;
    has_prev_ = false;
  }

  /// Protect `pdu` in place (writes counter/length/data-ID + CRC, then applies armed faults).
  bool protect(std::span<std::byte> pdu) noexcept {
    const bool active = faults_.bad_crc || faults_.repeat_counter || faults_.skip_counter;
    bool fire = false;
    if (active) {
      if (++fault_tick_ >= faults_.period) {
        fault_tick_ = 0;
        fire = true;
      }
    }
    const std::uint32_t cmax = nanom::layout::e2e::counter_max(cfg_.prof);
    std::uint32_t use_counter = counter_;
    if (fire && faults_.repeat_counter && has_prev_) {
      use_counter = prev_counter_;
    } else if (fire && faults_.skip_counter) {
      use_counter = (counter_ == cmax) ? 0u : counter_ + 1u;
    }
    if (!nanom::layout::e2e::protect(cfg_, pdu, use_counter)) return false;
    prev_counter_ = use_counter;
    has_prev_ = true;
    counter_ = (use_counter == cmax) ? 0u : use_counter + 1u;
    if (fire && faults_.bad_crc) corrupt_crc(pdu);
    return true;
  }

  /// Craft a frame with `tmpl` whose payload is copied into place, E2E-protected, and L4-committed.
  /// Returns total frame length, or 0 if `dst` is too small or E2E protection failed.
  template <class Template>
  std::size_t write(Template& tmpl, std::span<std::byte> dst, std::span<const std::byte> payload) noexcept {
    auto slot = tmpl.prepare(dst, payload.size());
    if (slot.empty() && !payload.empty()) return 0;
    if (!payload.empty()) std::memcpy(slot.data(), payload.data(), payload.size());
    if (!protect(slot)) return 0;
    return tmpl.commit(dst, payload.size());
  }

 private:
  void corrupt_crc(std::span<std::byte> pdu) const noexcept {
    const std::size_t off = cfg_.offset / 8;
    std::size_t crc_byte = off;
    if (cfg_.prof == profile::p04) crc_byte = off + 8;  // P04: [len:2][cnt:2][data_id:4][crc:4]
    if (crc_byte < pdu.size()) pdu[crc_byte] ^= std::byte{0xFF};
  }

  config cfg_{};
  std::uint32_t counter_ = 0;
  e2e_faults faults_{};
  std::uint32_t fault_tick_ = 0;
  std::uint32_t prev_counter_ = 0;
  bool has_prev_ = false;
};

/// Append a big-endian custom CRC trailer (e.g. nanom::crc16_modbus, nanom::crc32c, or
/// nanom::crc_custom<...>) to a payload written through a frame_template, with optional bad_crc
/// fault injection.
template <class Crc>
class crc_trailer {
 public:
  using value_type = decltype(Crc::compute(std::span<const std::byte>{}));
  static constexpr std::size_t trailer_bytes = sizeof(value_type);

  explicit crc_trailer(bool bad_crc = false) noexcept : bad_crc_(bad_crc) {}
  void bad_crc(bool on) noexcept { bad_crc_ = on; }

  template <class Template>
  std::size_t write(Template& tmpl, std::span<std::byte> dst, std::span<const std::byte> payload) const noexcept {
    const std::size_t total_pl = payload.size() + trailer_bytes;
    auto slot = tmpl.prepare(dst, total_pl);
    if (slot.size() < total_pl) return 0;
    if (!payload.empty()) std::memcpy(slot.data(), payload.data(), payload.size());
    value_type c = Crc::compute(std::span<const std::byte>(slot.data(), payload.size()));
    if (bad_crc_) c = static_cast<value_type>(c ^ value_type{0x5A});
    for (std::size_t i = 0; i < trailer_bytes; ++i) {
      slot[payload.size() + i] = std::byte(std::uint64_t(c) >> (8 * (trailer_bytes - 1 - i)));
    }
    return tmpl.commit(dst, total_pl);
  }

 private:
  bool bad_crc_ = false;
};

}  // namespace nanocraft

#endif  // NANOCRAFT_E2E_HPP_INCLUDED
