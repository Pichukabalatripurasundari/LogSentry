
import re
from datetime import datetime, timedelta
from collections import Counter, defaultdict

# Configuration
LOG_FILE = "sample_auth.log"
THRESHOLD = 5
WINDOW_MINUTES = 2

# Log format pattern
PATTERN = (
    r"(?P<timestamp>\d{4}-\d{2}-\d{2} "
    r"\d{2}:\d{2}:\d{2}) "
    r"username=(?P<username>\w+) "
    r"ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3}) "
    r"status=(?P<status>SUCCESS|FAILED)"
)


def parse_logs(file_path):
    parsed_logs = []
    malformed = 0

    with open(file_path, "r") as file:
        for line in file:
            match = re.fullmatch(PATTERN, line.strip())

            if match:
                log = match.groupdict()
                log["timestamp"] = datetime.strptime(
                    log["timestamp"], "%Y-%m-%d %H:%M:%S"
                )
                parsed_logs.append(log)
            else:
                malformed += 1

    return parsed_logs, malformed


def detect_brute_force(logs, threshold=THRESHOLD,
                       window_minutes=WINDOW_MINUTES):

    failed_by_ip = defaultdict(list)

    for log in logs:
        if log["status"] == "FAILED":
            failed_by_ip[log["ip"]].append(log["timestamp"])

    suspicious_ips = {}

    window = timedelta(minutes=window_minutes)

    for ip, times in failed_by_ip.items():
        times.sort()

        for i in range(len(times)):
            count = 0

            for j in range(i, len(times)):
                if times[j] - times[i] <= window:
                    count += 1
                else:
                    break

            if count >= threshold:
                suspicious_ips[ip] = count
                break

    return suspicious_ips


def main():
    try:
        logs, malformed = parse_logs(LOG_FILE)

        successful = sum(
            1 for log in logs if log["status"] == "SUCCESS"
        )

        failed = sum(
            1 for log in logs if log["status"] == "FAILED"
        )

        print("\n===== LOGSENTRY WEEK 2 REPORT =====")
        print("Total valid logs:", len(logs))
        print("Successful logins:", successful)
        print("Failed logins:", failed)
        print("Malformed lines:", malformed)

        # Count failures per IP
        ip_counts = Counter(
            log["ip"] for log in logs
            if log["status"] == "FAILED"
        )

        print("\n===== TOP 5 FAILED LOGIN IPs =====")

        for ip, count in ip_counts.most_common(5):
            print(ip, ":", count, "failures")

        # Brute-force detection
        suspicious = detect_brute_force(logs)

        print("\n===== BRUTE-FORCE DETECTION =====")

        if suspicious:
            for ip, count in suspicious.items():
                print("ALERT! Suspicious IP:", ip)
                print("Failures within 2 minutes:", count)
        else:
            print("No suspicious IP addresses detected.")

    except FileNotFoundError:
        print("Error: Log file not found!")


if __name__ == "__main__":
    main()
