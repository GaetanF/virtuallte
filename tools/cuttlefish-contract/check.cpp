// Strict compatibility check of the VirtualLTE voice contract against the
// Cuttlefish implementation itself (not a re-reading of the spec):
//  - the real Cuttlefish codec (modem_simulator/mbim_voice_codec.cpp) encodes
//    every command, our MBIM handler decodes it, and vice versa;
//  - CALL_LIST: our bytes must equal Cuttlefish's EncodeCallList bytes and
//    decode with its DecodeCallList;
//  - audio: the real header helpers of webrtc/modem_audio_bridge.cpp decode
//    our packets, and our packets pass the bridge's acceptance rules
//    (size, type, format, one 20 ms frame) using its own constants;
//  - statuses: ours are the MbimBackend::StatusCode values Cuttlefish maps;
//  - with HAVE_LIBMBIM (Linux, libmbim-glib): our complete DEVICE_SERVICES,
//    CALL_LIST and indication messages go through the very libmbim calls
//    Cuttlefish's mbim_backend.cpp makes.
// Built and run by tools/check-cuttlefish-contract.sh.
#include <algorithm>
#include <cassert>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "cuttlefish/host/commands/modem_simulator/mbim_voice_codec.h"
#include "cuttlefish/host/frontend/webrtc/modem_audio_bridge.h"

extern "C" {
#include "mbim_frontend/mbim_handlers.h"
#include "mbim_frontend/mbim_indications.h"
#include "mbim_frontend/mbim_protocol.h"
#include "mbim_frontend/mbim_voice.h"
#include "modem_state/modem_state.h"
#include "voice/voice_audio.h"
}

#ifdef HAVE_LIBMBIM
#include "libmbim_check.h"
#endif

namespace cfv = cuttlefish::virtuallte_voice;
namespace cfa = cuttlefish::modem_audio;
using VoiceCall = cuttlefish::MbimBackend::VoiceCall;
using Backend = cuttlefish::MbimBackend;

static int g_fail;
#define CHECK(c)                                                          \
  do {                                                                    \
    if (!(c)) {                                                           \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);   \
      g_fail++;                                                           \
    }                                                                     \
  } while (0)

// ---- fake modem behind our handler ----
static struct {
  std::string number;
  uint32_t id = 0, ms = 0;
  char digit = 0;
  int mute = -1;
  std::vector<mbim_voice_call> calls;
} g;

static int f_dial(void*, const char* n, uint32_t* id) {
  g.number = n;
  *id = 9;
  mbim_voice_call c{};
  c.id = 9;
  c.state = 2;
  std::snprintf(c.number, sizeof(c.number), "%s", n);
  g.calls = {c};
  return 0;
}
static int f_answer(void*, uint32_t id) { g.id = id; return 0; }
static int f_hangup(void*, uint32_t id) { g.id = id; return 0; }
static int f_dtmf(void*, uint32_t id, char d, uint32_t ms) {
  g.id = id; g.digit = d; g.ms = ms; return 0;
}
static int f_mute(void*, bool m) { g.mute = m; return 0; }
static size_t f_list(void*, mbim_voice_call* out, size_t max) {
  size_t n = g.calls.size() < max ? g.calls.size() : max;
  for (size_t i = 0; i < n; i++) out[i] = g.calls[i];
  return n;
}
static const mbim_voice_ops kOps = {true,   MBIM_VOICE_AUDIO_PCM8K, f_dial,
                                    f_answer, f_hangup, f_dtmf, f_mute,
                                    f_list, nullptr};

static uint32_t handle(uint32_t cid, bool set, const std::vector<uint8_t>& ib,
                       std::vector<uint8_t>* out) {
  out->assign(8192, 0);
  uint32_t len = 0;
  uint32_t st = mbim_voice_handle(&kOps, cid, set, ib.data(),
                                  (uint32_t)ib.size(), out->data(),
                                  (uint32_t)out->size(), &len);
  out->resize(len);
  return st;
}

static mbim_voice_call ours(const VoiceCall& v) {
  mbim_voice_call c{};
  c.id = v.call_id;
  c.state = (uint32_t)v.state;
  c.mt = v.mobile_terminated;
  c.end_cause = v.end_cause;
  std::snprintf(c.number, sizeof(c.number), "%s", v.number.c_str());
  return c;
}

static bool same(const std::vector<VoiceCall>& a,
                 const std::vector<VoiceCall>& b) {
  if (a.size() != b.size()) return false;
  for (size_t i = 0; i < a.size(); i++)
    if (a[i].call_id != b[i].call_id || a[i].state != b[i].state ||
        a[i].mobile_terminated != b[i].mobile_terminated ||
        a[i].end_cause != b[i].end_cause || a[i].number != b[i].number)
      return false;
  return true;
}

static void check_call_lists() {
  std::vector<std::vector<VoiceCall>> cases;
  cases.push_back({});
  cases.push_back({{1, 2, false, "+33611223344", 0}});
  cases.push_back({{1, 0, false, "+33611223344", 0},
                   {2, 4, true, "", 0},
                   {3, 6, true, "0611", 486},
                   {4, 3, false, "*#21#", 0}});
  std::vector<VoiceCall> full;
  for (uint32_t i = 1; i <= MBIM_VOICE_MAX_CALLS; i++)
    full.push_back({i, (int)(i % 7), (i & 1) != 0,
                    i == 5 ? std::string(64, '7') : std::to_string(i * 1111),
                    i % 7 == 6 ? 16u : 0u});
  cases.push_back(full);

  for (const auto& calls : cases) {
    std::vector<mbim_voice_call> c;
    for (const auto& v : calls) c.push_back(ours(v));
    std::vector<uint8_t> buf(16384);
    uint32_t n = mbim_voice_build_call_list(buf.data(), (uint32_t)buf.size(),
                                            c.data(), c.size());
    CHECK(n > 0);
    buf.resize(n);
    auto dec = cfv::DecodeCallList(buf.data(), buf.size());
    CHECK(dec.has_value() && same(*dec, calls));
    auto theirs = cfv::EncodeCallList(calls);
    CHECK(theirs == buf);
    // Our CALL_LIST query answer is the same encoding.
    g.calls = c;
    std::vector<uint8_t> out;
    CHECK(handle(MBIM_VOICE_CID_CALL_LIST, false, {}, &out) == 0);
    CHECK(out == theirs);
  }
}

static void check_commands() {
  std::vector<uint8_t> out;

  CHECK(handle(MBIM_VOICE_CID_CAPABILITIES, false, {}, &out) == 0);
  auto caps = cfv::DecodeCapabilities(out.data(), out.size());
  CHECK(caps.has_value() && *caps == cfv::kAudioPcmS16le8k);
  CHECK(out == cfv::EncodeCapabilities(cfv::kAudioPcmS16le8k));

  for (const char* num : {"+33611223344", "112", "*#21#", "0611#"}) {
    g = {};
    CHECK(handle(MBIM_VOICE_CID_DIAL, true, cfv::EncodeDial(num), &out) == 0);
    CHECK(g.number == num);
    auto dec = cfv::DecodeCallList(out.data(), out.size());
    CHECK(dec && dec->size() == 1 && (*dec)[0].call_id == 9 &&
          (*dec)[0].state == cuttlefish::MbimBackend::CallStateDialing &&
          (*dec)[0].number == num);
  }

  g = {};
  CHECK(handle(MBIM_VOICE_CID_ANSWER, true, cfv::EncodeCallId(7), &out) == 0);
  CHECK(g.id == 7);
  g = {};
  CHECK(handle(MBIM_VOICE_CID_HANGUP, true, cfv::EncodeCallId(8), &out) == 0);
  CHECK(g.id == 8);

  // Every byte the Cuttlefish side accepts as a digit, we accept, and only
  // those (Cuttlefish validates +VTS with IsDtmfDigit before encoding).
  for (int ch = 1; ch < 256; ch++) {
    g = {};
    uint32_t st = handle(MBIM_VOICE_CID_DTMF, true,
                         cfv::EncodeDtmf(3, (char)ch, 150), &out);
    if (cfv::IsDtmfDigit((char)ch)) {
      CHECK(st == 0 && g.id == 3 && g.digit == (char)ch && g.ms == 150);
    } else {
      CHECK(st != 0);
    }
  }

  for (bool m : {true, false}) {
    g = {};
    CHECK(handle(MBIM_VOICE_CID_MUTE, true, cfv::EncodeMute(m), &out) == 0);
    CHECK(g.mute == (m ? 1 : 0));
  }
}

static void check_statuses() {
  std::vector<uint8_t> out;

  // The codes call_service.cpp (MbimVoiceError) tells apart.
  CHECK(mbim_voice_status(-EAGAIN) == Backend::StatusNotRegistered);
  CHECK(mbim_voice_status(-ENOTSUP) == Backend::StatusNoDeviceSupport);
  CHECK(mbim_voice_status(-EINVAL) == Backend::StatusInvalidParameters);
  CHECK(mbim_voice_status(-ENOENT) == Backend::StatusInvalidParameters);
  CHECK(mbim_voice_status(-EIO) == Backend::StatusFailure);

  // Cuttlefish sends one HANGUP per call, never CallId 0 (the contract's
  // HANGUP carries one CallId): 0 is rejected, nothing is hung up.
  g = {};
  CHECK(handle(MBIM_VOICE_CID_HANGUP, true, cfv::EncodeCallId(0), &out) ==
        Backend::StatusInvalidParameters);
  CHECK(g.id == 0);
}

// ---- complete MBIM messages, as Cuttlefish receives them ----
static std::vector<uint8_t> command_done(const uint8_t* uuid, uint32_t cid,
                                         uint32_t type,
                                         const std::vector<uint8_t>& ib) {
  std::vector<uint8_t> cmd(48 + ib.size(), 0), resp(8192, 0);
  auto wr = [&](size_t o, uint32_t v) {
    for (int i = 0; i < 4; i++) cmd[o + i] = (uint8_t)(v >> (8 * i));
  };
  wr(0, MBIM_COMMAND_MSG);
  wr(4, (uint32_t)cmd.size());
  wr(8, 7);
  wr(12, 1);
  std::memcpy(&cmd[20], uuid, 16);
  wr(36, cid);
  wr(40, type);
  wr(44, (uint32_t)ib.size());
  if (!ib.empty()) std::memcpy(&cmd[48], ib.data(), ib.size());
  modem_state st;
  modem_state_init_defaults(&st);
  mbim_handler_actions a{};
  a.voice = &kOps;
  uint32_t rl = 0;
  CHECK(mbim_handlers_handle_command(cmd.data(), (uint32_t)cmd.size(), &st, &a,
                                     resp.data(), &rl, nullptr, nullptr));
  resp.resize(rl);
  return resp;
}

static std::vector<uint8_t> g_ind;
static bool capture(void*, const uint8_t* d, uint32_t n) {
  g_ind.assign(d, d + n);
  return true;
}

static void check_messages() {
  // DEVICE_SERVICES lists the voice UUID (voice on).
  auto ds = command_done(UUID_BASIC_CONNECT, MBIM_CID_DEVICE_SERVICES, 0, {});
  CHECK(ds.size() > 48 &&
        std::search(ds.begin(), ds.end(), cfv::kServiceUuid,
                    cfv::kServiceUuid + 16) != ds.end());
  // CALL_LIST indication: Cuttlefish's DecodeCallList reads its buffer.
  g.calls = {ours({4, 3, false, "+33611223344", 0})};
  std::vector<uint8_t> info(1024);
  uint32_t n = mbim_voice_build_call_list(info.data(), (uint32_t)info.size(),
                                          g.calls.data(), g.calls.size());
  CHECK(mbim_indications_emit_voice_call_list(capture, nullptr, info.data(), n));
  CHECK(g_ind.size() == 44 + n);   // INDICATE_STATUS header: 44 bytes
  auto dec = cfv::DecodeCallList(g_ind.data() + 44, g_ind.size() - 44);
  CHECK(dec && dec->size() == 1 && (*dec)[0].call_id == 4 &&
        (*dec)[0].state == Backend::CallStateAlerting);

#ifdef HAVE_LIBMBIM
  LibmbimInputs in;
  in.device_services = ds;
  in.caps_done = command_done(cfv::kServiceUuid, cfv::kCidCapabilities, 0, {});
  in.dial_done = command_done(cfv::kServiceUuid, cfv::kCidDial, 1,
                              cfv::EncodeDial("+33611223344"));
  in.list_done = command_done(cfv::kServiceUuid, cfv::kCidCallList, 0, {});
  in.hangup0_done = command_done(cfv::kServiceUuid, cfv::kCidHangup, 1,
                                 cfv::EncodeCallId(0));
  in.indication = g_ind;
  in.invalid_parameters = Backend::StatusInvalidParameters;
  g_fail += LibmbimCheck(in);
#else
  std::printf("libmbim: not available, message-level parsing skipped\n");
#endif
}

// The acceptance rules of ModemAudioBridge::HandlePacket, with its constants.
static bool bridge_accepts(const uint8_t* p, size_t size, uint32_t call_fmt) {
  if (size < cfa::kHeaderSize || size > cfa::kMaxPacketSize) return false;
  cfa::Header h = cfa::DecodeHeader(p);
  switch (h.type) {
    case cfa::kPacketStart:
      return cfa::SampleRateForFormat(h.format) != 0 && h.call_id != 0;
    case cfa::kPacketStop:
      return true;
    case cfa::kPacketAudio: {
      size_t samples = (size - cfa::kHeaderSize) / 2;
      return h.format == call_fmt && (size - cfa::kHeaderSize) % 2 == 0 &&
             samples == cfa::SamplesPerFrame(cfa::SampleRateForFormat(h.format));
    }
    default:
      return false;
  }
}

static void check_audio() {
  uint8_t pkt[VOICE_AUDIO_MAX_PKT];
  int16_t pcm[160];
  for (int i = 0; i < 160; i++) pcm[i] = (int16_t)(i * 300 - 24000);

  CHECK(VOICE_AUDIO_HDR_LEN == cfa::kHeaderSize);
  CHECK(VOICE_AUDIO_MAX_PKT == cfa::kMaxPacketSize);
  CHECK(VOICE_AUDIO_START == cfa::kPacketStart &&
        VOICE_AUDIO_STOP == cfa::kPacketStop &&
        VOICE_AUDIO_AUDIO == cfa::kPacketAudio);
  CHECK(VOICE_AUDIO_FMT_PCM8K == cfa::kFormatPcm8k &&
        VOICE_AUDIO_FMT_PCM16K == cfa::kFormatPcm16k);
  CHECK(voice_audio_frame_samples(VOICE_AUDIO_FMT_PCM8K) ==
        cfa::SamplesPerFrame(8000));

  // VirtualLTE -> Cuttlefish: START, AUDIO, STOP.
  size_t n = voice_audio_encode(pkt, sizeof(pkt), VOICE_AUDIO_START, 5, 0,
                                VOICE_AUDIO_FMT_PCM8K, nullptr, 0);
  cfa::Header h = cfa::DecodeHeader(pkt);
  CHECK(h.type == cfa::kPacketStart && h.call_id == 5 &&
        h.format == cfa::kFormatPcm8k);
  CHECK(bridge_accepts(pkt, n, 0));
  n = voice_audio_encode(pkt, sizeof(pkt), VOICE_AUDIO_AUDIO, 5, 42,
                         VOICE_AUDIO_FMT_PCM8K, pcm, 160);
  h = cfa::DecodeHeader(pkt);
  CHECK(h.type == cfa::kPacketAudio && h.call_id == 5 && h.sequence == 42);
  CHECK(bridge_accepts(pkt, n, cfa::kFormatPcm8k));
  CHECK(pkt[16] == (uint8_t)pcm[0] && pkt[17] == (uint8_t)((uint16_t)pcm[0] >> 8));
  n = voice_audio_encode(pkt, sizeof(pkt), VOICE_AUDIO_STOP, 5, 0,
                         VOICE_AUDIO_FMT_PCM8K, nullptr, 0);
  CHECK(cfa::DecodeHeader(pkt).type == cfa::kPacketStop &&
        bridge_accepts(pkt, n, 0));

  // Cuttlefish -> VirtualLTE: the bridge's uplink frame (SendUplink layout).
  std::vector<uint8_t> up(cfa::kHeaderSize + 2 * 160);
  cfa::EncodeHeader({cfa::kPacketAudio, 5, 7, cfa::kFormatPcm8k}, up.data());
  for (int i = 0; i < 160; i++) {
    up[16 + 2 * i] = (uint16_t)pcm[i] & 0xff;
    up[16 + 2 * i + 1] = (uint16_t)pcm[i] >> 8;
  }
  voice_audio_pkt rx{};
  CHECK(voice_audio_decode(up.data(), up.size(), &rx) == 0);
  CHECK(rx.type == VOICE_AUDIO_AUDIO && rx.call_id == 5 && rx.sequence == 7 &&
        rx.n_samples == 160 && !std::memcmp(rx.samples, pcm, sizeof(pcm)));
}

int main() {
  check_call_lists();
  check_commands();
  check_statuses();
  check_messages();
  check_audio();
  if (g_fail) {
    std::fprintf(stderr, "cuttlefish contract: %d failure(s)\n", g_fail);
    return 1;
  }
  std::printf("cuttlefish contract: OK (voice codec, CALL_LIST bytes, "
              "DTMF digits, audio packets)\n");
  return 0;
}
