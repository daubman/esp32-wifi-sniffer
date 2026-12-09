#pragma once
#include <stdint.h>
#include <stdbool.h>

// push-command channel: commands arrive via mqtt subscription (queued by the
// broker while the device is sniffing, delivered at uplink) or via POST /cmd
// on the device's http server while it is connected. handlers only parse and
// record intent here - the main loop polls and executes, so nothing runs in
// the wrong task context.
//
// commands are json:
//   {"cmd":"stay","minutes":N}     stay fully connected (wifi+mqtt+http) for N
//                                  minutes instead of resuming the duty cycle.
//                                  coverage pauses - explicit tradeoff.
//   {"cmd":"capture","id":"x","macs":["aa:bb:.."],"channel":6,"minutes":30}
//                                  same tasking as the tracked.json capture
//                                  object, but immediate.
//   {"cmd":"config"}               force tracked.json refetch at this uplink
//   {"cmd":"reboot"}               reboot (acts immediately)
//   {"cmd":"cancel"}               cancel stay mode / pending capture tasking

// parse a command payload. safe to call from mqtt or http handler context.
void cmd_handle(const char *payload, int len);

// polled by the main loop. each returns true once per request (consumed).
bool cmd_take_stay(uint32_t *minutes_out);
bool cmd_take_capture(char *id_out, int id_cap, uint8_t macs[][6], int *nmacs_out, uint8_t *channel_out, uint32_t *minutes_out);
bool cmd_take_config_refresh(void);
bool cmd_take_cancel(void);

// stay-mode state, owned by the main loop but visible to /status
void cmd_set_stay_active(uint32_t remaining_s);
uint32_t cmd_stay_remaining_s(void);
