#pragma once
#include <stdint.h>

// small http server, alive only while the device is connected: started when
// the uplink window opens, stopped before disconnect - except in stay mode,
// where it runs continuously. endpoints:
//   GET  /health   minimal liveness - answers "are you there" cheaply
//   GET  /status   full device state: firmware, uptime, boots, epoch sequence,
//                  connect-failure counters, heap, stay-mode and capture state
//   POST /cmd      same command channel as mqtt - direct push while connected
void httpd_start_if_needed(void);
void httpd_stop_if_running(void);

// status fields owned by the main loop, rendered by /status
void httpd_set_status(uint32_t epoch_seq, uint32_t connfails, uint32_t uplink_fails);
