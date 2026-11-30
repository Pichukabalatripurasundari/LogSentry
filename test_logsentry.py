
from datetime import datetime, timedelta
from logsentry import detect_brute_force


def create_log(ip, minutes, status="FAILED"):
    return {
        "timestamp": datetime(2026, 11, 30, 10, 0, 0)
                    + timedelta(minutes=minutes),
        "username": "admin",
        "ip": ip,
        "status": status
    }


def test_detect_repeated_failed_logins():
    logs = [
        create_log("192.168.1.99", 0),
        create_log("192.168.1.99", 0.2),
        create_log("192.168.1.99", 0.4),
        create_log("192.168.1.99", 0.8),
        create_log("192.168.1.99", 1.5)
    ]

    result = detect_brute_force(logs)

    assert "192.168.1.99" in result


def test_no_alert_for_spread_out_logins():
    logs = [
        create_log("192.168.1.50", 0),
        create_log("192.168.1.50", 60),
        create_log("192.168.1.50", 120),
        create_log("192.168.1.50", 180),
        create_log("192.168.1.50", 240)
    ]

    result = detect_brute_force(logs)

    assert "192.168.1.50" not in result


def test_successful_logins_are_not_counted():
    logs = [
        create_log("192.168.1.60", 0, "SUCCESS"),
        create_log("192.168.1.60", 0.2, "SUCCESS"),
        create_log("192.168.1.60", 0.4, "SUCCESS"),
        create_log("192.168.1.60", 0.8, "SUCCESS"),
        create_log("192.168.1.60", 1.5, "SUCCESS")
    ]

    result = detect_brute_force(logs)

    assert "192.168.1.60" not in result
