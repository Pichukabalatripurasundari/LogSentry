
# LogSentry - Brute-force Login Detector

## About
LogSentry is a beginner-level Python cybersecurity project.
It reads authentication logs and extracts timestamps,
usernames, IP addresses, and login statuses.

## Features
- Reads authentication log files
- Extracts information using Regular Expressions
- Identifies successful and failed logins
- Counts malformed log entries
- Displays a summary report

## Technologies Used
- Python
- Regular Expressions
- VS Code

## How to Run
1. Download or clone this repository.
2. Open the project folder in VS Code.
3. Run: python logsentry.py

## Ethical and Legal Note
Scanning or attacking systems you do not own or have
written permission to test is illegal.
This project uses only generated sample logs.
No real user credentials or private system logs are used.

## Author
Cybersecurity Intern


## Week 2 - Brute-force Detection

### Features
- Counts failed login attempts per IP address.
- Displays top 5 IP addresses.
- Detects 5 or more failed attempts within 2 minutes.
- Uses datetime and sliding time windows.
- Supports configurable threshold and time window.
- Skips malformed log entries.

### Testing
Automated tests are written using pytest.

Run tests:
python -m pytest -v

### Detection Rule
An IP address is flagged when it has at least
5 failed login attempts within a 2-minute window.

### Ethical and Legal Note
This project uses generated sample authentication logs only.
Only analyse systems you own or have permission to test.

