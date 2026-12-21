import os
import threading

from fim.constants import OK, MODIFIED, DELETED, NEW, INVALID


def normalize_path(path):
    """Convert a path to an absolute, normalized path."""
    return os.path.normpath(os.path.abspath(path))


def is_within(path, folder):
    """Check whether path is inside folder or is the folder itself."""
    try:
        return os.path.commonpath(
            [normalize_path(path), normalize_path(folder)]
        ) == normalize_path(folder)
    except ValueError:
        return False


class Scanner:
    def __init__(
        self, db, crypto, protection, checker,
        key_dir=None, data_dir=None, lock=None
    ):
        self.db = db
        self.crypto = crypto
        self.protection = protection
        self.checker = checker

        self.key_dir = normalize_path(key_dir) if key_dir else None
        self.data_dir = normalize_path(data_dir) if data_dir else None

        self.lock = lock or threading.RLock()

        # Current alerts, indexed by file path.
        self.alerts = {}

        # Prevent repeated logs for the same issue.
        self.seen_issues = set()

    def _is_protected(self, path):
        """Prevent scanning the application's own keys and database."""
        protected_dirs = [self.key_dir, self.data_dir]

        return any(
            folder and is_within(path, folder)
            for folder in protected_dirs
        )

    def _find_folder(self, path):
        """Find the monitored folder containing this path."""
        matches = [
            folder for folder in self.db.get_folders()
            if is_within(path, folder) and normalize_path(path) != normalize_path(folder)
        ]

        return max(matches, key=len) if matches else None

    def _walk_files(self, folder):
        """Recursively find files while skipping protected directories."""
        for root, dirs, files in os.walk(folder):
            dirs[:] = [
                directory for directory in dirs
                if not self._is_protected(os.path.join(root, directory))
            ]

            for filename in files:
                path = normalize_path(os.path.join(root, filename))

                if not self._is_protected(path):
                    yield path

    def add_folder(self, path):
        """Add a folder and create its initial file baseline."""
        folder = normalize_path(path)

        if not os.path.isdir(folder):
            raise ValueError("Folder does not exist.")

        if self._is_protected(folder):
            raise ValueError("Cannot monitor the application's private data folder.")

        with self.lock:
            existing = [normalize_path(p) for p in self.db.get_folders()]

            if folder in existing:
                return False

            self.db.add_folder(folder)

            count = 0

            for file_path in self._walk_files(folder):
                sha, mac = self.crypto.hash_file(file_path)

                self.protection.save_record(
                    file_path,
                    folder,
                    sha,
                    mac,
                    os.path.getsize(file_path),
                    commit=False
                )
                count += 1

            self.db.commit()
            self.protection.update_manifest()

            self.db.log(
                "FOLDER_ADDED",
                folder,
                f"Initial baseline created for {count} files"
            )

            return True

    def remove_folder(self, path):
        """Remove a monitored folder and its baseline records."""
        folder = normalize_path(path)

        with self.lock:
            existing = [normalize_path(p) for p in self.db.get_folders()]

            if folder not in existing:
                return False

            self.db.remove_folder(folder)
            self.protection.update_manifest()

            # Remove alerts belonging to the removed folder.
            for alert_path in list(self.alerts):
                if is_within(alert_path, folder):
                    self.alerts.pop(alert_path, None)

            self.db.log(
                "FOLDER_REMOVED",
                folder,
                "Folder removed from monitoring"
            )

            return True

    def list_folders(self):
        """Return all monitored folders."""
        return self.db.get_folders()

    def process_path(self, path):
        """
        Check one file and update the alert list.
        Used by both manual scanning and the real-time watcher.
        """
        path = normalize_path(path)

        with self.lock:
            folder = self._find_folder(path)

            if folder is None or self._is_protected(path):
                return None, None

            status, sha = self.checker.check_file(path)

            if status is None:
                # Remove stale alerts when a new file is deleted
                # before it receives a baseline record.
                self.alerts.pop(path, None)

                self.seen_issues = {
                    issue for issue in self.seen_issues
                    if issue[0] != path
                }

                return None, None

            if status == OK:
                self.alerts.pop(path, None)
                self.seen_issues = {
                    issue for issue in self.seen_issues
                    if issue[0] != path
                }
                return status, sha

            issue_key = (path, status, sha)

            if issue_key not in self.seen_issues:
                self.seen_issues.add(issue_key)

                self.db.log(
                    status.upper().replace(" ", "_"),
                    path,
                    f"Detected file status: {status}"
                )

            self.alerts[path] = {
                "path": path,
                "status": status,
                "sha256": sha
            }

            return status, sha

    def scan_all(self):
        """Scan all monitored folders and detect missing files too."""
        with self.lock:
            found_files = set()

            # Find files currently present on disk.
            for folder in self.db.get_folders():
                for path in self._walk_files(folder):
                    found_files.add(path)

            results = {}

            # Check all existing files.
            for path in found_files:
                status, sha = self.process_path(path)

                if status is not None:
                    results[path] = status

            # Check baseline files that are no longer on disk.
            for record in self.db.all_records():
                path = normalize_path(record["path"])

                if path not in found_files:
                    status, sha = self.process_path(path)

                    if status is not None:
                        results[path] = status

            manifest_ok = self.protection.verify_manifest()

            if not manifest_ok:
                self.db.log(
                    "MANIFEST_INVALID",
                    "",
                    "The signed baseline manifest failed verification"
                )

            self.db.log(
                "SCAN",
                "",
                f"Manual scan completed. Checked {len(results)} files"
            )

            summary = {
                "total": len(results),
                "ok": sum(s == OK for s in results.values()),
                "modified": sum(s == MODIFIED for s in results.values()),
                "deleted": sum(s == DELETED for s in results.values()),
                "new": sum(s == NEW for s in results.values()),
                "invalid": sum(s == INVALID for s in results.values()),
                "manifest_ok": manifest_ok
            }

            issues = [
                (path, status)
                for path, status in results.items()
                if status != OK
            ]

            return summary, issues

    def get_alerts(self):
        """Return a copy of the current alerts."""
        with self.lock:
            return list(self.alerts.values())

    def clear_alert(self, path):
        """Remove a path from the current alert display."""
        path = normalize_path(path)

        with self.lock:
            self.alerts.pop(path, None)