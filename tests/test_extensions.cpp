// SPDX-License-Identifier: Apache-2.0
// Tests for nanom-181cfad & nanowire-771a5a6 integration:
//   * CustomWireCodec<F> (fixed-point + fallible validated enum) in frame_template & frame_ref
//   * IEEE 1588v2 / 802.1AS PTP compiled templates (L2 gPTP + UDP 319 + Follow_Up TLV + Announce)
//   * AUTOSAR E2E payload protector + fault injection & custom CRC trailers (e2e.hpp)
//   * Serial wire framing (COBS, SLIP, HDLC) round-trip (serial_framing.hpp)
//   * Template & frame explainer (debug.hpp)
#include "check.hpp"

#include <nanocraft/debug.hpp>
#include <nanocraft/e2e.hpp>
#include <nanocraft/nanocraft.hpp>
#include <nanocraft/serial_framing.hpp>

#include <nanowire/e2e.hpp>
#include <nanowire/packet.hpp>

#include <array>
#include <cmath>
#include <cstdint>
#include <span>
#include <string>

namespace {

// --- 1. Custom wire_codec types (fixed-point temperature + fallible validated enum) ---

struct fixed_temp_c {
  float celsius = 0.0f;
};

enum class sensor_mode : std::uint8_t { idle = 0, active = 1, fault = 2 };

struct sensor_hdr {
  nanom::be<std::uint16_t> seq;
  fixed_temp_c temp;
  sensor_mode mode;
  std::uint8_t reserved;
};

}  // namespace

template <>
struct nanom::wire_codec<fixed_temp_c> {
  using wire_type = nanom::be<std::int16_t>;
  static constexpr fixed_temp_c decode(std::int16_t raw) noexcept { return {float(raw) * 0.01f}; }
  static constexpr std::int16_t encode(fixed_temp_c v) noexcept { return std::int16_t(v.celsius * 100.0f); }
};

template <>
struct nanom::wire_codec<sensor_mode> {
  using wire_type = std::uint8_t;
  static constexpr sensor_mode decode(std::uint8_t raw) noexcept { return static_cast<sensor_mode>(raw); }
  static constexpr nanom::expected<std::uint8_t, const char*> encode(sensor_mode m) noexcept {
    const auto u = static_cast<std::uint8_t>(m);
    if (u > 2) return nanom::unexpected<const char*>("bad sensor_mode");
    return u;
  }
};

NANOM_DESCRIBE(sensor_hdr, seq, temp, mode, reserved);

template <>
struct nanocraft::layer_info<sensor_hdr> {
  static constexpr std::string_view name = "sensor";
};

namespace {

bool udp_csum_ok(const nanowire::packet& pkt) {
  if (!pkt.udp()) return false;
  const std::size_t seg_len = (pkt.payload_offset() - pkt.l4_offset()) + pkt.payload().size();
  return nanowire::l4_checksum_ok(pkt.l3_bytes(), nanowire::ip_proto::udp, pkt.data().subspan(pkt.l4_offset(), seg_len));
}

void test_custom_wire_codec_in_templates() {
  using namespace nanocraft::proto;
  auto tmpl = nanocraft::compile(
      eth{.dst = mac("02:00:00:00:00:02"), .src = mac("02:00:00:00:00:01")} /
      ipv4{.src = ip4("10.0.0.1"), .dst = ip4("10.0.0.2")} /
      udp{.src_port = 4000, .dst_port = 4001} /
      sensor_hdr{1, fixed_temp_c{21.50f}, sensor_mode::idle, 0});
  CHECK(tmpl.ok());

  std::array<std::byte, 128> buf{};
  std::size_t n = tmpl.write(buf, {});
  CHECK_EQ(n, tmpl.header_size);

  // Verify initial emitted values and valid IPv4 + UDP checksums
  auto pkt0 = nanowire::packet::parse(std::span<const std::byte>(buf.data(), n));
  CHECK(pkt0.ipv4() && pkt0.ipv4()->checksum_ok());
  CHECK(udp_csum_ok(pkt0));
  auto s0 = nanom::strct<sensor_hdr>(std::endian::big)(nanom::from(pkt0.payload()));
  CHECK(bool(s0));
  CHECK_EQ(std::uint16_t(s0->value.seq), 1u);
  CHECK(std::fabs(s0->value.temp.celsius - 21.50f) < 0.02f);
  CHECK(s0->value.mode == sensor_mode::idle);

  // Patch via template::set<>() using CustomWireCodec types (checksums stay valid!)
  tmpl.set<"sensor.temp">(fixed_temp_c{-12.34f});
  tmpl.set<"sensor.mode">(sensor_mode::active);
  // Fallible encode rejects invalid mode (99) without modifying the image
  tmpl.set<"sensor.mode">(static_cast<sensor_mode>(99));
  n = tmpl.write(buf, {});
  auto pkt1 = nanowire::packet::parse(std::span<const std::byte>(buf.data(), n));
  CHECK(pkt1.ipv4()->checksum_ok());
  CHECK(udp_csum_ok(pkt1));
  auto s1 = nanom::strct<sensor_hdr>(std::endian::big)(nanom::from(pkt1.payload()));
  CHECK(bool(s1));
  CHECK(std::fabs(s1->value.temp.celsius - (-12.34f)) < 0.02f);
  CHECK(s1->value.mode == sensor_mode::active);

  // In-place patch() on an already-written frame keeps L4 checksum valid
  tmpl.patch<"sensor.temp">(std::span<std::byte>(buf.data(), n), fixed_temp_c{36.75f});
  auto pkt2 = nanowire::packet::parse(std::span<const std::byte>(buf.data(), n));
  CHECK(udp_csum_ok(pkt2));
  auto s2 = nanom::strct<sensor_hdr>(std::endian::big)(nanom::from(pkt2.payload()));
  CHECK(bool(s2));
  CHECK(std::fabs(s2->value.temp.celsius - 36.75f) < 0.02f);

  // frame_ref::set<>() also supports CustomWireCodec
  nanocraft::frame_ref ref(tmpl, std::span<std::byte>(buf.data(), n));
  ref.set<"sensor.mode">(sensor_mode::fault);
  auto pkt3 = nanowire::packet::parse(std::span<const std::byte>(buf.data(), n));
  CHECK(udp_csum_ok(pkt3));
  auto s3 = nanom::strct<sensor_hdr>(std::endian::big)(nanom::from(pkt3.payload()));
  CHECK(bool(s3) && s3->value.mode == sensor_mode::fault);
}

void test_ptp_compiled_templates() {
  using namespace nanocraft::proto;
  const std::array<std::uint8_t, 8> cid{0x00, 0x1B, 0x19, 0xFF, 0xFE, 0x00, 0x01, 0x02};

  // L2 gPTP Follow_Up + 802.1AS Follow_Up Info TLV
  auto t_l2 = nanocraft::compile(
      eth{.dst = mac("01:80:c2:00:00:0e"), .src = mac("02:00:00:00:00:01")} /
      vlan{.vid = 5, .pcp = 6} /
      ptp_header{.message_type = ptp_msg_type::follow_up, .clock_identity = cid, .sequence_id = 10} /
      ptp_sync_body{.seconds = 1700000000ULL, .nanoseconds = 123456789u} /
      ptp_followup_info_tlv{.cumulative_scaled_rate_offset = 42, .gm_time_base_indicator = 3});
  CHECK(t_l2.ok());
  t_l2.set<"ptp.sequence_id">(11);
  t_l2.set<"ptp.correction_field">(65536);

  std::array<std::byte, 256> buf{};
  std::size_t n = t_l2.write(buf, {});
  auto pkt = nanowire::packet::parse(std::span<const std::byte>(buf.data(), n));
  CHECK_EQ(pkt.ethertype(), ethertype::ptp);
  auto p = pkt.ptp();
  CHECK(p.has_value());
  CHECK_EQ(p->sequence_id(), 11u);
  CHECK_EQ(p->correction_field(), 65536);
  CHECK_EQ(p->message_length(), 34u + 10u + 32u);
  CHECK(p->follow_up_info().has_value());
  CHECK_EQ(p->follow_up_info()->cumulative_scaled_rate_offset, 42);

  // L4 PTPv2 over UDP port 319
  auto t_udp = nanocraft::compile(
      eth{} / ipv4{.src = ip4("10.0.0.1"), .dst = ip4("224.0.1.129")} /
      udp{.src_port = port::ptp_event, .dst_port = port::ptp_event} /
      ptp_header{.transport_specific = 0, .message_type = ptp_msg_type::sync, .sequence_id = 1} /
      ptp_sync_body{.seconds = 500, .nanoseconds = 1000});
  CHECK(t_udp.ok());
  t_udp.set<"ptp.sequence_id">(2);
  n = t_udp.write(buf, {});
  auto pkt2 = nanowire::packet::parse(std::span<const std::byte>(buf.data(), n));
  CHECK(pkt2.ipv4()->checksum_ok());
  CHECK(udp_csum_ok(pkt2));
  CHECK(pkt2.ptp().has_value());
  CHECK_EQ(pkt2.ptp()->sequence_id(), 2u);
  CHECK_EQ(pkt2.ptp()->timestamp()->seconds, 500ULL);
}

void test_e2e_and_crc_trailer() {
  using namespace nanocraft::proto;
  auto tmpl = nanocraft::compile(
      eth{} / ipv4{.src = ip4("10.0.0.1"), .dst = ip4("10.0.0.2")} /
      udp{.src_port = 30500, .dst_port = 30500} /
      soad_pdu_header{.id = 0x100});
  CHECK(tmpl.ok());

  const nanowire::e2e::config cfg{.prof = nanowire::e2e::profile::p05, .data_id = 0x5678, .max_delta_counter = 1};
  nanocraft::e2e_protector tx(cfg);
  nanowire::e2e::checker rx(cfg);

  std::array<std::byte, 16> pl{};
  pl[4] = std::byte{0x42};
  std::array<std::byte, 256> buf{};

  // Normal frames: counter 0, 1 -> both ok, UDP checksum valid
  for (int i = 0; i < 2; ++i) {
    const std::size_t n = tx.write(tmpl, buf, pl);
    CHECK(n > 0);
    auto pkt = nanowire::packet::parse(std::span<const std::byte>(buf.data(), n));
    CHECK(udp_csum_ok(pkt));
    bool checked = false;
    for (auto pdu : nanowire::soad_pdus(pkt.payload())) {
      CHECK(nanowire::e2e::check_pdu(rx, pdu) == nanowire::e2e::status::ok);
      checked = true;
    }
    CHECK(checked);
  }

  // Inject bad_crc fault -> wrong_crc (while L4 UDP checksum stays valid!)
  tx.inject({.bad_crc = true, .period = 1});
  {
    const std::size_t n = tx.write(tmpl, buf, pl);
    CHECK(n > 0);
    auto pkt = nanowire::packet::parse(std::span<const std::byte>(buf.data(), n));
    CHECK(udp_csum_ok(pkt));
    for (auto pdu : nanowire::soad_pdus(pkt.payload())) {
      CHECK(nanowire::e2e::check_pdu(rx, pdu) == nanowire::e2e::status::wrong_crc);
    }
  }

  // Inject repeat_counter -> repeated
  tx.inject({.repeat_counter = true, .period = 1});
  {
    // First advance rx with a clean frame
    tx.clear_faults();
    const std::size_t n1 = tx.write(tmpl, buf, pl);
    for (auto pdu : nanowire::soad_pdus(nanowire::packet::parse({buf.data(), n1}).payload()))
      CHECK(nanowire::e2e::usable(nanowire::e2e::check_pdu(rx, pdu)) ||
            nanowire::e2e::check_pdu(rx, pdu) == nanowire::e2e::status::repeated);
    tx.inject({.repeat_counter = true, .period = 1});
    const std::size_t n2 = tx.write(tmpl, buf, pl);
    for (auto pdu : nanowire::soad_pdus(nanowire::packet::parse({buf.data(), n2}).payload()))
      CHECK(nanowire::e2e::check_pdu(rx, pdu) == nanowire::e2e::status::repeated);
  }

  // Custom CRC32C trailer
  nanocraft::crc_trailer<nanom::crc32c> trailer;
  const std::size_t nc = trailer.write(tmpl, buf, pl);
  CHECK(nc > 0);
  auto pktc = nanowire::packet::parse({buf.data(), nc});
  CHECK(udp_csum_ok(pktc));
  for (auto pdu : nanowire::soad_pdus(pktc.payload())) {
    CHECK_EQ(pdu.data.size(), pl.size() + 4);
    const std::uint32_t expected = nanom::crc32c::compute(pdu.data.first(pl.size()));
    const std::uint32_t got = (std::uint32_t(std::uint8_t(pdu.data[pl.size()])) << 24) |
                              (std::uint32_t(std::uint8_t(pdu.data[pl.size() + 1])) << 16) |
                              (std::uint32_t(std::uint8_t(pdu.data[pl.size() + 2])) << 8) |
                              std::uint32_t(std::uint8_t(pdu.data[pl.size() + 3]));
    CHECK_EQ(got, expected);
  }
}

void test_serial_framing_and_debug() {
  using namespace nanocraft::proto;
  auto tmpl = nanocraft::compile(
      eth{} / ipv4{.src = ip4("10.0.0.1"), .dst = ip4("10.0.0.2")} /
      udp{.src_port = 1234, .dst_port = 5678} /
      someip{.service_id = 0x1234, .method_id = 0x8001});
  CHECK(tmpl.ok());

  std::array<std::byte, 128> raw_frame{};
  const std::size_t n = tmpl.write(raw_frame, {});
  const std::span<const std::byte> frame(raw_frame.data(), n);

  // COBS / SLIP / HDLC round-trip
  std::array<std::byte, 512> wire{};

  const std::size_t nc = nanocraft::serial::encode_cobs(frame, wire);
  CHECK(nc > 0);
  auto dc = nanocraft::serial::cobs_frame()(nanom::from(std::span<const std::byte>(wire.data(), nc)));
  CHECK(bool(dc) && dc->value.size() == n);
  if (dc) CHECK_BYTES(std::span<const std::byte>(dc->value), frame);

  const std::size_t ns = nanocraft::serial::encode_slip(frame, wire);
  CHECK(ns > 0);
  auto ds = nanocraft::serial::slip_frame()(nanom::from(std::span<const std::byte>(wire.data(), ns)));
  CHECK(bool(ds) && ds->value.size() == n);
  if (ds) CHECK_BYTES(std::span<const std::byte>(ds->value), frame);

  const std::size_t nh = nanocraft::serial::encode_hdlc(frame, wire);
  CHECK(nh > 0);
  auto dh = nanocraft::serial::hdlc_frame()(nanom::from(std::span<const std::byte>(wire.data(), nh)));
  CHECK(bool(dh) && dh->value.size() == n);
  if (dh) CHECK_BYTES(std::span<const std::byte>(dh->value), frame);

  // Buffer-too-small returns 0 cleanly
  std::array<std::byte, 4> tiny{};
  CHECK_EQ(nanocraft::serial::encode_cobs(frame, tiny), 0u);
  CHECK_EQ(nanocraft::serial::encode_slip(frame, tiny), 0u);
  CHECK_EQ(nanocraft::serial::encode_hdlc(frame, tiny), 0u);

  // debug.hpp explain_template & explain_frame
  const std::string tdump = nanocraft::explain_template(tmpl);
  CHECK(tdump.find("-- eth") != std::string::npos);
  CHECK(tdump.find("-- ipv4") != std::string::npos);
  CHECK(tdump.find("-- udp") != std::string::npos);
  CHECK(tdump.find("-- someip") != std::string::npos);
  const std::string fdump = nanocraft::explain_frame(tmpl, frame);
  CHECK(fdump.find("service_id") != std::string::npos);
}

}  // namespace

int main() {
  test_custom_wire_codec_in_templates();
  test_ptp_compiled_templates();
  test_e2e_and_crc_trailer();
  test_serial_framing_and_debug();
  return t::done("test_extensions");
}
