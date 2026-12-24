from network_anomaly_detector import (
    NetworkEvent,
    detect_anomalies,
    normalize_row,
)


def test_normalize_common_fields():
    event = normalize_row({
        "@timestamp": "2026-01-01T00:00:00Z",
        "id.orig_h": "10.0.0.1",
        "id.resp_h": "10.0.0.2",
        "id.resp_p": "443",
        "proto": "TCP",
        "orig_bytes": "1200",
        "action": "allowed",
    })
    assert event.src_ip == "10.0.0.1"
    assert event.dst_port == 443
    assert event.bytes == 1200


def test_port_scan_and_rare_destination():
    records = [
        NetworkEvent(float(i), "10.0.0.5", f"10.0.0.{i}", 1000 + i, "tcp", 50, "allowed")
        for i in range(1, 12)
    ]
    report = detect_anomalies(records, window_seconds=60)
    kinds = {item["type"] for item in report["findings"]}
    assert "possible-port-scan" in kinds
    assert "rare-destination" in kinds


def test_repeated_beacon_candidate():
    records = [
        NetworkEvent(float(i * 300), "10.0.0.5", "10.0.0.9", 443, "tcp", 100, "allowed")
        for i in range(4)
    ]
    report = detect_anomalies(records, window_seconds=300)
    assert any(item["type"] == "repeated-beacon-candidate" for item in report["findings"])


def test_offline_boundary():
    report = detect_anomalies([], window_seconds=300)
    assert report["offline_only"] is True
    assert report["network_activity_performed"] is False


def test_port_scan_does_not_accumulate_across_windows():
    records = [
        NetworkEvent(float(i * 60), "10.0.0.5", "10.0.0.9", 1000 + i, "tcp", 50, "allowed")
        for i in range(10)
    ]
    report = detect_anomalies(records, window_seconds=60)
    assert not any(item["type"] == "possible-port-scan" for item in report["findings"])


def test_port_scan_crossing_fixed_window_boundary_is_detected():
    records = [
        NetworkEvent(float(55 + i), "10.0.0.5", "10.0.0.9", 1000 + i, "tcp", 50, "allowed")
        for i in range(10)
    ]
    report = detect_anomalies(records, window_seconds=60)
    scan = next(item for item in report["findings"] if item["type"] == "possible-port-scan")
    assert scan["evidence"]["window_start"] == 55.0
    assert scan["evidence"]["window_end"] == 64.0


def test_invalid_destination_ports_are_rejected():
    for invalid_port in ("-1", "65536", "22.5"):
        try:
            normalize_row({"timestamp": 1, "dst_port": invalid_port})
        except ValueError as exc:
            assert "Invalid destination port" in str(exc)
        else:
            raise AssertionError(f"accepted invalid port: {invalid_port}")


def test_normalize_row_rejects_invalid_ports_and_byte_counts():
    import pytest
    from network_anomaly_detector import normalize_row

    for row in (
        {"timestamp": 1, "dst_port": 0},
        {"timestamp": 1, "dst_port": 65536},
        {"timestamp": 1, "dst_port": 22.5},
        {"timestamp": 1, "bytes": -1},
        {"timestamp": 1, "bytes": 1.5},
        {"timestamp": 1, "bytes": "nan"},
    ):
        with pytest.raises(ValueError):
            normalize_row(row)


def test_normalize_row_accepts_valid_port_and_zero_bytes():
    from network_anomaly_detector import normalize_row

    event = normalize_row({"timestamp": 1, "dst_port": "443", "bytes": 0})
    assert event.dst_port == 443
    assert event.bytes == 0
