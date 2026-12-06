// SPDX-License-Identifier: Apache-2.0
// nanocraft/debug.hpp — opt-in Wireshark-style explainer for compiled frame templates and crafted
// frames, built on <nanom/debug.hpp>. Never included by frame_template.hpp.
//
//   std::puts(nanocraft::explain_template(tmpl).c_str());
//   std::puts(nanocraft::explain_frame(tmpl, frame_span).c_str());
#ifndef NANOCRAFT_DEBUG_HPP_INCLUDED
#define NANOCRAFT_DEBUG_HPP_INCLUDED

#include "frame_template.hpp"

#include <nanom/debug.hpp>

#include <cstddef>
#include <span>
#include <string>
#include <utility>

namespace nanocraft {

/// Field-by-field breakdown of a frame buffer matching `tmpl`'s compiled layer stack.
template <class... L>
inline std::string explain_frame(const frame_template<L...>& tmpl, std::span<const std::byte> frame) {
  using M = typename frame_template<L...>::meta;
  std::string out;
  out += "=== frame (" + std::to_string(frame.size()) + " bytes, header " + std::to_string(M::header_size) +
         " bytes) ===\n";
  if (!tmpl.ok()) {
    out += "  <template compile error: " + std::string(tmpl.error()) + ">\n";
    return out;
  }
  if (frame.size() < M::header_size) {
    out += "  <truncated: expected at least " + std::to_string(M::header_size) + " header bytes>\n";
    return out;
  }
  [&]<std::size_t... I>(std::index_sequence<I...>) {
    (
        [&] {
          using Layer = std::tuple_element_t<I, std::tuple<L...>>;
          using W = wire_t<Layer>;
          out += "-- " + std::string(M::names[I]) + " [offset " + std::to_string(M::offsets[I]) + ", " +
                 std::to_string(M::sizes[I]) + "B] --\n";
          out += nanom::explain<W>(frame.subspan(M::offsets[I], M::sizes[I]), std::endian::big);
        }(),
        ...);
  }(std::make_index_sequence<sizeof...(L)>{});
  if (frame.size() > M::header_size) {
    out += "-- payload (" + std::to_string(frame.size() - M::header_size) + " bytes) --\n";
  }
  return out;
}

/// Field-by-field breakdown of `tmpl`'s prebuilt header image.
template <class... L>
inline std::string explain_template(const frame_template<L...>& tmpl) {
  return explain_frame(tmpl, std::span<const std::byte>(tmpl.header().data(), tmpl.header().size()));
}

}  // namespace nanocraft

#endif  // NANOCRAFT_DEBUG_HPP_INCLUDED
