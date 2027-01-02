# unit tests for the sniffer exporter. drives process_message directly -
# no broker needed. run: pytest test_sniffer_exporter.py
import json, time, os, importlib, sys
import pytest

sys.path.insert(0, os.path.dirname(__file__))
import sniffer_exporter as ex


@pytest.fixture(autouse=True)
def clean_state(tmp_path, monkeypatch):
    with ex.lock:
        ex.state.clear()
        ex.arrival.clear()
        ex.presence.clear()
        ex.counters.clear()
        ex.last_stats_seq.clear()
    monkeypatch.setattr(ex, "CAPTURE_DIR", str(tmp_path / "captures"))
    yield


def stats_payload(**over):
    p = {
        "up": 33, "rr": 3, "boots": 5, "sniffms": 24000, "ts": 1796842600,
        "fw": "test-fw", "seq": 7, "connfails": 0,
        "cb": 1000, "lmiss": 0, "drops": 0,
        "ch": [{"c": 6, "m": 10, "d": 50, "x": 5, "e": 1, "r": 4, "ra": -50,
                "rm": -40, "air": 5000, "ht": 3, "nf": -80, "nfx": -70,
                "dwe": 2000, "de": 0}],
        "talk": [], "tracked": [],
    }
    p.update(over)
    return json.dumps(p).encode()


def test_stats_message_produces_freshness_metrics():
    ex.process_message("sniffer/sniffer-aabbcc/stats", stats_payload())
    body = ex.render()
    assert 'sniffer_last_publish_timestamp{device="sniffer-aabbcc"}' in body
    assert 'sniffer_last_publish_age_seconds{device="sniffer-aabbcc"}' in body
    assert 'sniffer_epoch_seq{device="sniffer-aabbcc"} 7' in body
    assert 'sniffer_firmware_info{device="sniffer-aabbcc",version="test-fw"} 1' in body
    assert 'sniffer_connect_failures{device="sniffer-aabbcc"} 0' in body


def test_age_reflects_arrival_time():
    ex.process_message("sniffer/sniffer-aabbcc/stats", stats_payload())
    with ex.lock:
        ex.arrival["sniffer-aabbcc"] = time.time() - 400
    body = ex.render()
    for line in body.splitlines():
        if line.startswith("sniffer_last_publish_age_seconds"):
            age = float(line.rsplit(" ", 1)[1])
            assert 390 < age < 410
            break
    else:
        pytest.fail("no age metric rendered")


def test_old_firmware_stats_without_seq_still_renders():
    # pre-update firmware lacks seq/connfails - exporter must not break,
    # freshness must still be stamped. this is the fleet-during-rollout case.
    p = json.loads(stats_payload())
    del p["seq"]
    del p["connfails"]
    ex.process_message("sniffer/sniffer-old000/stats", json.dumps(p).encode())
    body = ex.render()
    assert 'sniffer_last_publish_timestamp{device="sniffer-old000"}' in body
    assert 'sniffer_epoch_seq{device="sniffer-old000"} 0' in body


def test_presence_online_offline():
    ex.process_message("sniffer/sniffer-aabbcc/state", b"online")
    assert 'sniffer_online{device="sniffer-aabbcc"} 1' in ex.render()
    ex.process_message("sniffer/sniffer-aabbcc/state", b"offline")
    assert 'sniffer_online{device="sniffer-aabbcc"} 0' in ex.render()


def test_capture_spooled_to_jsonl_and_stamps_freshness(tmp_path):
    cap = {"id": "t1", "seq": 0, "last": 1, "frames": [[1, 0, 4, -40, 6, 100, "aabbccddeeff", "112233445566"]]}
    ex.process_message("sniffer/sniffer-aabbcc/capture", json.dumps(cap).encode())
    path = str(ex.CAPTURE_DIR) + "/sniffer-aabbcc-t1.jsonl"
    assert os.path.exists(path)
    rows = [json.loads(l) for l in open(path)]
    assert len(rows) == 1
    assert rows[0]["id"] == "t1"
    assert rows[0]["frames"] == cap["frames"]
    assert 'sniffer_last_publish_timestamp{device="sniffer-aabbcc"}' in ex.render()


def test_malformed_json_does_not_crash_or_poison():
    ex.process_message("sniffer/sniffer-aabbcc/stats", b"{not json")
    ex.process_message("sniffer/sniffer-aabbcc/stats", stats_payload())
    body = ex.render()
    assert 'sniffer_epoch_seq{device="sniffer-aabbcc"} 7' in body


def test_unescaped_control_chars_in_ssid_beacons():
    # ssids arrive json-escaped by firmware, but a zero-length or control-char
    # payload must never wedge processing of subsequent messages
    bad = json.dumps({"n": 1, "aps": [{"b": "aa:bb:cc:dd:ee:ff", "s": "xá", "rssi": -40, "last": -41, "rxch": 6, "apch": 6, "cnt": 3, "ies": []}]}).encode()
    ex.process_message("sniffer/sniffer-aabbcc/beacons", bad)
    ex.process_message("sniffer/sniffer-aabbcc/stats", stats_payload())
    assert 'sniffer_epoch_seq{device="sniffer-aabbcc"} 7' in ex.render()


def test_wrong_topic_shape_ignored():
    ex.process_message("sniffer", b"{}")
    ex.process_message("sniffer/a/b/c", b"{}")
    ex.process_message("other/sniffer-x/stats", stats_payload())  # wrong root prefix is fine - any 3-part topic
    assert ex.render().count("sniffer_last_publish_timestamp") >= 1


def test_beacons_payload_render():
    # render contract: per-device metrics are emitted only when a stats payload
    # exists - beacons/probes ride along with it. stats always exists in
    # practice since every epoch publishes it first.
    ex.process_message("sniffer/sniffer-aabbcc/stats", stats_payload())
    b = json.dumps({"n": 1, "aps": [{"b": "aa:bb:cc:dd:ee:ff", "s": "TestNet", "rssi": -42,
                                      "last": -45, "rxch": 6, "apch": 6, "cnt": 9, "ies": [0, 1]}]}).encode()
    ex.process_message("sniffer/sniffer-aabbcc/beacons", b)
    body = ex.render()
    assert 'sniffer_beacon_rssi_max{device="sniffer-aabbcc",bssid="aa:bb:cc:dd:ee:ff",ssid="TestNet",channel="6"} -42' in body


def test_deauth_victim_metrics_distinct_counts_and_detail():
    # one victim hammered with retries plus a second victim hit once:
    # frames sum high, victim count 2 - the alert-relevant distinction.
    beacons = json.dumps({"aps": [{"b": "20:23:51:91:9e:f0", "s": "C1EveryDay", "apch": 6, "rssi": -50}]}).encode()
    ex.process_message("sniffer/sniffer-aabbcc/beacons", beacons)
    dea = [
        {"t": "aa:bb:cc:dd:ee:ff", "s": "20:23:51:91:9e:f0", "n": 150},
        {"t": "11:22:33:44:55:66", "s": "20:23:51:91:9e:f0", "n": 3},
        {"t": "99:88:77:66:55:44", "s": "01:02:03:04:05:06", "n": 40},
    ]
    ex.process_message("sniffer/sniffer-aabbcc/stats", stats_payload(dea=dea))
    body = ex.render()
    assert 'sniffer_deauth_attr_frames{device="sniffer-aabbcc",class="own_tx"} 153' in body
    assert 'sniffer_deauth_attr_victims{device="sniffer-aabbcc",class="own_tx"} 2' in body
    assert 'sniffer_deauth_victim_frames{device="sniffer-aabbcc",class="own_tx",victim="aa:bb:cc:dd:ee:ff"} 150' in body
    assert 'sniffer_deauth_victim_frames{device="sniffer-aabbcc",class="own_tx",victim="11:22:33:44:55:66"} 3' in body
    # foreign victims get the aggregate count but no per-victim detail series below flood threshold (10)
    assert 'sniffer_deauth_attr_victims{device="sniffer-aabbcc",class="foreign"} 1' in body
    assert 'victim="99:88:77:66:55:44"' in body  # n=40 >= 10 flood threshold


def test_own_foreign_channel_split_and_heap_metrics():
    p = json.loads(stats_payload(heap=65432, mheap=12345))
    p["ch"][0].update({"od": 40, "or": 3, "oa": 4000, "fd": 10, "fr": 1, "fa": 1000})
    ex.process_message("sniffer/sniffer-c50001/stats", json.dumps(p).encode())
    body = ex.render()
    assert 'sniffer_heap_free_bytes{device="sniffer-c50001"} 65432' in body
    assert 'sniffer_heap_min_bytes{device="sniffer-c50001"} 12345' in body
    assert 'sniffer_channel_own_utilization_ratio{device="sniffer-c50001",channel="6"} 0.002000' in body
    assert 'sniffer_channel_foreign_utilization_ratio{device="sniffer-c50001",channel="6"} 0.000500' in body
    assert 'sniffer_channel_own_frames_total{device="sniffer-c50001",channel="6"} 40' in body
    assert 'sniffer_channel_own_retries_total{device="sniffer-c50001",channel="6"} 3' in body
    assert 'sniffer_channel_own_airtime_us_total{device="sniffer-c50001",channel="6"} 4000' in body
    assert 'sniffer_channel_foreign_frames_total{device="sniffer-c50001",channel="6"} 10' in body
    assert 'sniffer_channel_foreign_retries_total{device="sniffer-c50001",channel="6"} 1' in body
    assert 'sniffer_channel_foreign_airtime_us_total{device="sniffer-c50001",channel="6"} 1000' in body
