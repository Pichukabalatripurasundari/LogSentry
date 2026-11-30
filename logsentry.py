
import re

log_file = "sample_auth.log"

parsed_logs = []
malformed_lines = 0

pattern = (
    r"(?P<timestamp>\d{4}-\d{2}-\d{2} "
    r"\d{2}:\d{2}:\d{2}) "
    r"username=(?P<username>\w+) "
    r"ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3}) "
    r"status=(?P<status>SUCCESS|FAILED)"
)

try:
    with open(log_file, "r") as file:
        for line in file:
            line = line.strip()

            match = re.fullmatch(pattern, line)

            if match:
                parsed_logs.append(match.groupdict())
            else:
                malformed_lines += 1

    successful = sum(
        1 for log in parsed_logs
        if log["status"] == "SUCCESS"
    )

    failed = sum(
        1 for log in parsed_logs
        if log["status"] == "FAILED"
    )

    print("\n===== LOGSENTRY REPORT =====")

    for log in parsed_logs:
        print(log)

    print("\n===== SUMMARY =====")
    print("Total valid logs:", len(parsed_logs))
    print("Successful logins:", successful)
    print("Failed logins:", failed)
    print("Malformed lines:", malformed_lines)

except FileNotFoundError:
    print("Error: Log file not found!")
