# File Integrity & Tampering Detection System

A Windows command-line tool (Python) that monitors folders and detects **modified, deleted and new files**
using **SHA-256**, **HMAC-SHA256** and **RSA digital signatures**.

## Features
- Recursive folder monitoring with a signed baseline
- Real-time monitoring (Watchdog) and manual scan
- System Overview: total, safe, modified, deleted, new
- Manual Approve / Reject of detected changes
- Detects tampering with the baseline itself (signed records + signed manifest)
- Activity log in SQLite

## Setup
```
git clone <repo-url>
cd <repo-folder>
python -m venv venv
venv\Scripts\Activate.ps1
pip install -r requirements.txt
python main.py
```

## Project structure
```
.
├── main.py                  entry point                        [M2]
├── fim/
│   ├── constants.py         shared status names
│   ├── security/            cryptography, signed records, detection   [M1]
│   │   ├── crypto_utils.py
│   │   ├── protection.py
│   │   └── checker.py
│   ├── storage/             SQLite database                    [M1]
│   │   └── database.py
│   ├── monitoring/          scanning + real-time watcher       [M2]
│   │   ├── scanner.py
│   │   └── watcher.py
│   └── cli/                 terminal display                   [M2]
│       └── display.py
├── tests/
├── docs/                    handoff, team tasks, interfaces
├── requirements.txt
└── README.md
```

## Documentation
`docs/PROJECT_HANDOFF.md` | `docs/TEAM_TASKS.md` | `docs/INTERFACES.md`

## Where data is stored
`%LOCALAPPDATA%\FileIntegrityMonitor\keys` and `...\data\integrity.db` - outside the project, never committed.

## Team
Cryptography course project, CADT Year 3. Member 1: ______  Member 2: ______
