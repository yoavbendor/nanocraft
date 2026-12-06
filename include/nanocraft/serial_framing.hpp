// SPDX-License-Identifier: Apache-2.0
// nanocraft/serial_framing.hpp — opt-in serial wire framing adapters (COBS, SLIP RFC 1055, HDLC)
// over <nanom/framing.hpp> for HIL UART / SPI / CAN-over-serial links.
//
// Zero changes to frame_template: craft into a scratch buffer, then encode onto a serial link.
#ifndef NANOCRAFT_SERIAL_FRAMING_HPP_INCLUDED
#define NANOCRAFT_SERIAL_FRAMING_HPP_INCLUDED

#include <nanom/framing.hpp>

#include <cstddef>
#include <span>

namespace nanocraft::serial {

using nanom::cobs_decode;
using nanom::cobs_encode;
using nanom::cobs_frame;
using nanom::hdlc_decode;
using nanom::hdlc_encode;
using nanom::hdlc_frame;
using nanom::slip_decode;
using nanom::slip_encode;
using nanom::slip_frame;

/// Encode a crafted frame with COBS + trailing 0x00 delimiter into `dst`. Returns bytes written,
/// or 0 if `dst` is too small.
inline std::size_t encode_cobs(std::span<const std::byte> frame, std::span<std::byte> dst,
                               bool trailing_zero = true) noexcept {
  nanom::span_sink sink(dst);
  auto r = nanom::cobs_encode(frame, sink, trailing_zero);
  return r ? *r : 0;
}

/// Encode a crafted frame with SLIP (RFC 1055) into `dst`. Returns bytes written, or 0 on error.
inline std::size_t encode_slip(std::span<const std::byte> frame, std::span<std::byte> dst,
                               bool leading_end = true) noexcept {
  nanom::span_sink sink(dst);
  auto r = nanom::slip_encode(frame, sink, leading_end);
  return r ? *r : 0;
}

/// Encode a crafted frame with HDLC (0x7E flags, 0x7D byte-stuffing) into `dst`. Returns bytes
/// written, or 0 on error.
inline std::size_t encode_hdlc(std::span<const std::byte> frame, std::span<std::byte> dst) noexcept {
  nanom::span_sink sink(dst);
  auto r = nanom::hdlc_encode(frame, sink);
  return r ? *r : 0;
}

}  // namespace nanocraft::serial

#endif  // NANOCRAFT_SERIAL_FRAMING_HPP_INCLUDED
