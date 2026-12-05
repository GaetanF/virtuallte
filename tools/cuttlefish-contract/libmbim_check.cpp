// Parses VirtualLTE's complete MBIM messages with the libmbim calls that
// Cuttlefish's mbim_backend.cpp makes (QueryVoiceCapabilities,
// QueryVoiceFormats, Voice, VoiceIndication). See check.cpp.
#include "libmbim_check.h"

#include <cstdio>
#include <cstring>

#include <libmbim-glib.h>

#include "cuttlefish/host/commands/modem_simulator/mbim_voice_codec.h"

namespace cfv = cuttlefish::virtuallte_voice;

static int g_fail;
#define CHECK(c)                                                          \
  do {                                                                    \
    if (!(c)) {                                                           \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);   \
      g_fail++;                                                           \
    }                                                                     \
  } while (0)

static MbimMessage* msg(const std::vector<uint8_t>& b) {
  return mbim_message_new(b.data(), (guint32)b.size());
}

int LibmbimCheck(const LibmbimInputs& in) {
  GError* error = nullptr;
  MbimUuid voice_uuid;
  std::memcpy(voice_uuid.a, cfv::kServiceUuid, 16);

  // QueryVoiceCapabilities: device_services_response_parse, UUID lookup.
  MbimMessage* m = msg(in.device_services);
  guint32 count = 0, max_dss = 0;
  MbimDeviceServiceElementArray* services = nullptr;
  CHECK(mbim_message_response_get_result(m, MBIM_MESSAGE_TYPE_COMMAND_DONE,
                                         &error));
  CHECK(mbim_message_device_services_response_parse(m, &count, &max_dss,
                                                    &services, &error));
  bool listed = false;
  for (guint32 i = 0; services && i < count && services[i]; ++i) {
    if (mbim_uuid_cmp(&services[i]->device_service_id, &voice_uuid)) {
      listed = true;
      CHECK(services[i]->cids_count == 7);
      for (guint32 c = 0; c < services[i]->cids_count; c++)
        CHECK(services[i]->cids[c] == c + 1);
    }
  }
  CHECK(listed);
  mbim_device_service_element_array_free(services);
  mbim_message_unref(m);

  guint svc = mbim_register_custom_service(&voice_uuid, "virtuallte-voice");
  CHECK(svc != 0);

  // QueryVoiceFormats and Voice(kDial / kList): raw information buffers.
  const std::vector<uint8_t>* done[] = {&in.caps_done, &in.dial_done,
                                        &in.list_done};
  for (int i = 0; i < 3; i++) {
    m = msg(*done[i]);
    CHECK(mbim_message_response_get_result(m, MBIM_MESSAGE_TYPE_COMMAND_DONE,
                                           &error));
    CHECK(mbim_message_command_done_get_service(m) == (MbimService)svc);
    guint32 len = 0;
    const guint8* buf =
        mbim_message_command_done_get_raw_information_buffer(m, &len);
    if (i == 0) {
      auto f = cfv::DecodeCapabilities(buf, buf ? len : 0);
      CHECK(f && *f == cfv::kAudioPcmS16le8k);
    } else {
      auto calls = cfv::DecodeCallList(buf, buf ? len : 0);
      CHECK(calls && calls->size() == 1);
    }
    mbim_message_unref(m);
  }

  // An error status reaches Cuttlefish as a GError carrying our code
  // (ClassifyError -> TransportError::Rejected(code)).
  m = msg(in.hangup0_done);
  CHECK(!mbim_message_response_get_result(m, MBIM_MESSAGE_TYPE_COMMAND_DONE,
                                          &error));
  CHECK(error && (uint32_t)error->code == in.invalid_parameters);
  g_clear_error(&error);
  mbim_message_unref(m);

  // VoiceIndication: routed by service, then CID CALL_LIST.
  m = msg(in.indication);
  CHECK(mbim_message_get_message_type(m) == MBIM_MESSAGE_TYPE_INDICATE_STATUS);
  CHECK(mbim_message_indicate_status_get_service(m) == (MbimService)svc);
  CHECK(mbim_message_indicate_status_get_cid(m) == cfv::kCidCallList);
  guint32 len = 0;
  const guint8* buf =
      mbim_message_indicate_status_get_raw_information_buffer(m, &len);
  auto calls = cfv::DecodeCallList(buf, buf ? len : 0);
  CHECK(calls && calls->size() == 1);
  mbim_message_unref(m);
  std::printf("libmbim %d.%d.%d: DEVICE_SERVICES, COMMAND_DONE, error status "
              "and CALL_LIST indication parsed as Cuttlefish does\n",
              MBIM_MAJOR_VERSION, MBIM_MINOR_VERSION, MBIM_MICRO_VERSION);
  return g_fail;
}
