// libmbim side of the contract check, in its own translation unit: the
// libmbim headers and VirtualLTE's C headers define clashing MBIM names.
#pragma once
#include <cstdint>
#include <vector>

struct LibmbimInputs {
  std::vector<uint8_t> device_services;  // COMMAND_DONE, voice on
  std::vector<uint8_t> caps_done, dial_done, list_done, hangup0_done;
  std::vector<uint8_t> indication;       // CALL_LIST INDICATE_STATUS
  uint32_t invalid_parameters = 0;
};

// Number of failed checks.
int LibmbimCheck(const LibmbimInputs& in);
