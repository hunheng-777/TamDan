# TamDan – File Integrity and Tampering Detection System

## 1. Project Overview

**TamDan** is a Python-based File Integrity and Tampering Detection System (FIM) designed to monitor files and detect unauthorized changes.

The system creates a baseline of monitored files using cryptographic hashing and authentication. It continuously checks files to identify modifications, deletions, and newly created files.

TamDan also provides real-time monitoring and allows users to approve or reject detected changes through a command-line interface.

## 2. Project Objectives

- Protect file integrity using cryptographic techniques.
- Detect unauthorized file modifications and deletions.
- Identify newly created files in monitored directories.
- Provide real-time file monitoring.
- Maintain file integrity records and activity logs.
- Allow users to approve or reject detected changes.

## 3. Main Features

### File Integrity Monitoring
- Add and remove folders from monitoring.
- Create file integrity baselines.
- Perform manual file scans.
- Detect modified, deleted, and newly created files.

### Real-Time Monitoring
- Monitor filesystem activities while the application is running.
- Detect file changes automatically.
- Display alerts when suspicious changes are detected.

### Cryptographic Security
- SHA-256 hashing for file integrity checking.
- HMAC for data authentication.
- RSA digital signatures for integrity record verification.
- Manifest verification to detect unauthorized changes to stored integrity records.

### Change Management
- Approve detected changes to update the trusted baseline.
- Reject detected changes to keep the existing baseline.
- Skip alerts and review them later.

### Activity Logging
- Record important monitoring activities.
- Display system activity logs.
- Track detected file changes and user decisions.

## 4. Technologies Used

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| SHA-256 | File hashing |
| HMAC | Data authentication |
| RSA | Digital signatures |
| SQLite | Store monitoring records |
| Watchdog | Real-time filesystem monitoring |
| Rich | Command-line interface and dashboard |

## 5. System Architecture

The project is organized into several modules:

```text
TamDan/
│
├── main.py
│
├── fim/
│   ├── cli/
│   │   └── display.py
│   │
│   ├── monitoring/
│   │   ├── scanner.py
│   │   └── watcher.py
│   │
│   ├── security/
│   │   ├── checker.py
│   │   ├── crypto_utils.py
│   │   └── protection.py
│   │
│   ├── storage/
│   │   └── database.py
│   │
│   └── constants.py
│
├── requirements.txt
└── README.md
```

### Module Responsibilities

- **main.py:** Main application controller and menu management.
- **cli/display.py:** Displays the user interface, dashboard, alerts, and activity logs.
- **monitoring/scanner.py:** Scans monitored folders and detects file status changes.
- **monitoring/watcher.py:** Handles real-time filesystem events.
- **security/crypto_utils.py:** Provides cryptographic operations.
- **security/checker.py:** Checks file integrity against stored baselines.
- **security/protection.py:** Protects integrity records and verifies the manifest.
- **storage/database.py:** Stores folder information, file baselines, and activity logs.
- **constants.py:** Defines file integrity status constants.

## 6. Installation and Setup

### Prerequisites

- Python 3.12 or later
- Git
- Windows operating system (the current application uses Windows-specific functionality)

### Step 1: Clone the Repository

```bash
git clone https://github.com/hunheng-777/TamDan.git
cd TamDan
```

### Step 2: Create a Virtual Environment

```bash
python -m venv venv
```

### Step 3: Activate the Virtual Environment

For Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

### Step 4: Install Dependencies

```bash
pip install -r requirements.txt
```

### Step 5: Run the Application

```bash
python main.py
```

## 7. How to Use

After starting the application, the main menu provides the following options:

1. Add a monitoring folder.
2. Remove a monitoring folder.
3. List monitoring folders.
4. Perform a manual scan.
5. View the dashboard.
6. Start real-time monitoring.
7. View activity logs.
0. Exit the application.

### Example Workflow

1. Start TamDan.
2. Add a folder that you want to monitor.
3. The system creates baseline records for the existing files.
4. Start real-time monitoring.
5. Modify, delete, or create a file inside the monitored folder.
6. TamDan detects the change and displays an alert.
7. Choose whether to approve, reject, or skip the detected change.

## 8. File Integrity Status

TamDan uses five status types to describe the integrity condition of monitored files.

| Status | Meaning |
|---|---|
| **OK** | The file matches its trusted baseline. |
| **Modified** | The file content has been changed. |
| **Deleted** | A previously monitored file no longer exists. |
| **New** | A new file has been detected. |
| **Baseline Invalid** | The stored integrity record failed verification. |

## 9. Data and Security Storage

TamDan stores its application data outside the project directory.

On Windows, the application uses:

```text
%LOCALAPPDATA%\FileIntegrityMonitor\
│
├── keys\
│   └── Cryptographic keys
│
└── data\
    └── integrity.db
```

The database stores monitored folders, file baselines, integrity information, and activity logs.

Access permissions are restricted to help protect the stored application data.

**Important:** Keep the application data and cryptographic keys safe. Losing or replacing them may prevent verification of existing integrity records.

## 10. Project Limitations

- Real-time monitoring operates while the application is running.
- The current application is designed and tested for Windows.
- Monitoring is performed on the local filesystem.
- Users must manually decide whether detected changes should be approved or rejected.
- The current version does not provide remote monitoring or a centralized management server.

## 11. Development Team

TamDan is developed by two team members with different responsibilities.

| Member | Main Responsibilities |
|---|---|
| **Member 1** | Cryptographic security, file protection, integrity checking, and database management. |
| **Member 2** | File scanning, real-time monitoring, application control, and command-line interface. |

## 12. Conclusion

TamDan demonstrates how cryptographic techniques can be applied to protect file integrity and detect unauthorized modifications.

By combining SHA-256, HMAC, RSA digital signatures, SQLite storage, and real-time filesystem monitoring, the project provides a practical approach to file integrity monitoring and tampering detection.