# Python Log Analyzer

A modular, production-quality Python CLI tool built for cybersecurity students and practitioners to audit system log files, compile statistics, detect suspicious logins or brute-force signatures, and compute a dynamic security posture score.

## Architecture & Data Flow

```
                      +-------------------+
                      |       User        |
                      +-------------------+
                                |
                                | Runs CLI command with args
                                v
                      +-------------------+
                      |      main.py      | <--- (Configures logging/argparse)
                      +-------------------+
                                |
                                | Hands over filepath & filter parameters
                                v
                      +-------------------+
                      |     engine.py     |
                      +-------------------+
                         /             \
    Requests parses     /               \  Passes parsed lines
    line-by-line       /                 \ for analysis
                      v                   v
            +------------------+     +--------------------+
            |    parser.py     |     |    detector.py     |
            +------------------+     +--------------------+
            | Parses:          |     | Analyzes:          |
            | - Apache logs    |     | - Failed logins    |
            | - Syslog/Auth    |     | - Success logins   |
            | - Custom fallbacks|    | - Brute force (>5) |
            | - IP addresses   |     | - Security Score   |
            +------------------+     +--------------------+
                      \                   /
                       \                 / Summarized statistics 
                        v               v  and findings
                      +-------------------+
                      |     report.py     |
                      +-------------------+
                         /       |       \
                        /        |        \ Export formats
                       v         v         v
                   Console     *.txt     *.json     *.csv (pandas)
```

## Folder Structure

```
log-analyzer/
│
├── logs/                 # Folder containing sample log feeds
│   ├── sample.log        # Combined log (Syslog, Apache, errors, warnings)
│   ├── auth.log          # Simulated Linux sshd login audit records
│   └── apache.log        # Simulated Apache access webserver hits
│
├── reports/              # Default destination directory for exported reports
│
├── engine.py             # Analysis coordinator and filter application
├── parser.py             # Log line tokenization using Regular Expressions (Regex)
├── detector.py           # Intrusion/anomaly metrics and Security Scoring algorithm
├── report.py             # Formatted text printers and CSV/JSON/TXT file exporters
├── utils.py              # Logging config, color prints, and path validator
├── main.py               # Application entry point containing the CLI parser
├── requirements.txt      # Project library dependencies
├── README.md             # Developer documentation
└── .gitignore            # Version control exclusions
```

## Features

- **Multi-Format Regex Parsers**: Built-in support for Linux SSH authorization logs (`auth.log`) and Apache Access Web Server logs (`apache.log`) with a smart fallback parser for generic log formats.
- **Security Incident Identification**:
  - Automatically identifies authentication successes and failures.
  - Flags potential brute-force actions (defined as 5 or more failed login attempts from a single IP address).
- **Algorithmic Security Posture Score**:
  - Dynamically calculates a system's safety rating out of 100 based on error frequency, critical status, brute force indicators, and total failures.
  - Maps numerical grades to user-friendly visual star levels (1 to 5 stars) with clear checklist explanations.
- **Granular CLI Filters**: Filters input streams by severity levels (`INFO`, `WARNING`, `ERROR`, `CRITICAL`), source IP address, specific date (`YYYY-MM-DD`), or raw text search.
- **Extensive Export Capabilities**: Supports report exportation to structured JSON, plain TXT, or tabular CSV (utilizing `pandas` dataframes) for integration with external SIEM systems.
- **Clean Developer Logging**: Integrates Python's native `logging` framework to track processing metrics and system events.

## Installation

### Prerequisites
- Python 3.12 or higher.

### Steps
1. Clone this repository or locate the project directory:
   ```bash
   cd log-analyzer
   ```
2. Set up a virtual environment (optional but recommended):
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   ```
3. Install required libraries:
   ```bash
   pip install -r requirements.txt
   ```

## Usage

You can launch the log analyzer by running the `main.py` entry point.

```
usage: main.py [-h] [-f FLAG_FILE] [-l {INFO,WARNING,ERROR,CRITICAL}] [--ip IP] [-d DATE] [-s SEARCH] [-e {csv,json,txt,all}] [-o OUTPUT_DIR] [-v] [positional_file]

Python Log Analyzer - Cybersecurity Log Audit Tool.

positional arguments:
  positional_file       Path to the log file to analyze (positional).

options:
  -h, --help            show this help message and exit
  -f, --file FLAG_FILE  Path to the log file to analyze (flag).
  -l, --level {INFO,WARNING,ERROR,CRITICAL}
                        Filter logs by a specific level (INFO, WARNING, ERROR, CRITICAL).
  --ip IP               Filter logs by a specific source IP address.
  -d, --date DATE       Filter logs by date (format: YYYY-MM-DD).
  -s, --search SEARCH   Search for a specific case-insensitive keyword or pattern inside log entries.
  -e, --export {csv,json,txt,all}
                        Export report results inside 'reports/' directory in specified formats.
  -o, --output-dir OUTPUT_DIR
                        Custom output directory for exported reports (default: 'reports').
  -v, --verbose         Enable verbose debugging logs to console.
```

## Example Commands

### 1. Perform a basic analysis on the combined sample log
```bash
python main.py logs/sample.log
```

### 2. Analyze the authentication log filtering for Warnings/Failures
```bash
python main.py -f logs/auth.log --level WARNING
```

### 3. Extract actions from a specific suspect IP and export output to JSON
```bash
python main.py logs/sample.log --ip 192.168.1.100 --export json
```

### 4. Search web server hits for a specific endpoint and export all formats (TXT, JSON, CSV)
```bash
python main.py logs/apache.log --search "/admin" --export all
```

### 5. Run with verbose mode to inspect execution steps
```bash
python main.py logs/sample.log --verbose
```

## Screenshots

*A visualization of the CLI interface running with various arguments:*

### Standard Log Analysis Report
```
======================================
         PYTHON LOG ANALYZER           
    Cybersecurity Log & Audit Tool     
======================================

====================================
        LOG ANALYSIS REPORT
====================================

Total Entries : 24

INFO          : 12 (50.0%)
WARNING       : 9 (37.5%)
ERROR         : 2 (8.33%)
CRITICAL      : 1 (4.17%)

Failed Logins : 8 (80.0% of logins)
Successful    : 2 (20.0% of logins)

Security Score
------------------------
Rating        : ★★★☆☆
Score         : 58 / 100

Reasoning:
  ⚠ Critical system alerts detected (1 criticals)
  ✓ Low number of errors (2 errors)
  ⚠ Brute-force activity detected from 1 IP

Top IP Addresses
------------------------
192.168.1.100    7
192.168.1.10     4
192.168.1.5      3
10.0.0.15        3
172.16.4.21      2
192.168.1.12     2
192.168.1.11     1
192.168.1.20     1
192.168.1.100    1

Suspicious Activity
------------------------
Brute Force Detected!
IP: 192.168.1.100    Attempts: 7

====================================
```

## Future Roadmap

The following features represent future stages of development:
- [ ] **GUI Dashboard**: Build a desktop client using `Tkinter` or `PyQt`.
- [ ] **Web Integration**: Serve audit dashboards using a `FastAPI` back-end.
- [ ] **Real-time Monitoring**: Stream log entries dynamically as they write using `tail`-like tracking.
- [ ] **Email alerts**: Configure SMTP alerts to immediately notify SOC teams when brute-force threshold is breached.
- [ ] **AI Anomaly Detection**: Incorporate machine learning clustering models to discover zero-day log signatures.
- [ ] **VirusTotal API integration**: Query flagged IP addresses against IP reputation services.
- [ ] **GeoIP lookup**: Map source IPs to country codes and display geographical charts.
- [ ] **Docker containerization**: Bundle dependencies into containerized deployment setups.

## License

This project is open-source and available under the [MIT License](https://opensource.org/licenses/MIT).
