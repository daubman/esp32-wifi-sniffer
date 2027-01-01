// blackbox: NVS-backed flight recorder.
// answers the retrieval question: "why wasn't this board connecting?"
// rtc ram counters die when power does, and power is usually what killed the
// board - so the record lives in flash. one blob, rewritten on boot, on
// significant events, and on a 5-minute heartbeat. the heartbeat watermark is
// what separates "died silently" (power loss, brownout) from "alive but
// failing" (wifi marginality): if the watermark advanced but publishes did
// not, the board was powered and running the whole time.
// retrieval: the whole record prints to console at every boot. plug a dead
// board into a laptop and it tells its own story before anything else runs.
#pragma once
#include <stdint.h>

// event types
#define BB_EV_AUTHFAIL 1   // sta disconnected before ip (reason in payload)
#define BB_EV_DEAUTH   2   // sta disconnected after ip
#define BB_EV_NOIP     3   // uplink window exhausted without ip
#define BB_EV_CONNOK   4   // got ip
#define BB_EV_PUBOK    5   // epoch published
#define BB_EV_PUBFAIL  6   // mqtt never ready in window
#define BB_EV_RXWEDGE  7   // capture-path deafness vs scan census - deep-sleep recovery triggered

void blackbox_boot(int reset_reason);
void blackbox_event(uint8_t type, uint8_t reason, int8_t rssi, uint8_t channel);
void blackbox_heartbeat(uint32_t uptime_s);
void blackbox_flush(void);
uint32_t blackbox_boot_seq(void);
void blackbox_counters(uint32_t *panics, uint32_t *brownouts, uint32_t *wdt, uint32_t *noip, uint32_t *rxwedge);
int blackbox_boot_rrs(uint8_t *buf, int n);
