
import os
import time
import threading

from fim.storage.database import Database
from fim.security.crypto_utils import CryptoManager, secure_dir
from fim.security.protection import Protection
from fim.security.checker import Checker
from fim.monitoring.scanner import Scanner
from fim.monitoring.watcher import Watcher
from fim.cli.display import Display


class TamDanApp:
    """Main controller for the TamDan application."""

    def __init__(self):
        self.display = Display()
        self.db = None
        self.scanner = None
        self.watcher = None
        self.checker = None

        self.lock = threading.RLock()

    def initialize(self):
        """Initialize keys, database, and application components."""

        local_app_data = os.environ.get(
            "LOCALAPPDATA",
            os.path.expanduser("~")
        )

        app_dir = os.path.join(
            local_app_data,
            "FileIntegrityMonitor"
        )

        self.key_dir = os.path.join(app_dir, "keys")
        self.data_dir = os.path.join(app_dir, "data")

        os.makedirs(self.key_dir, exist_ok=True)
        os.makedirs(self.data_dir, exist_ok=True)

        # Restrict access to private application data.
        keys_secured = secure_dir(self.key_dir)
        data_secured = secure_dir(self.data_dir)

        if not keys_secured or not data_secured:
            self.display.show_message(
                "Warning: Could not fully restrict application "
                "directory permissions.",
                "yellow"
            )

        # Initialize security components.
        self.crypto = CryptoManager(self.key_dir)

        database_path = os.path.join(
            self.data_dir,
            "integrity.db"
        )

        self.db = Database(database_path)

        self.protection = Protection(
            self.db,
            self.crypto
        )

        self.checker = Checker(
            self.db,
            self.crypto,
            self.protection
        )

        self.scanner = Scanner(
            self.db,
            self.crypto,
            self.protection,
            self.checker,
            key_dir=self.key_dir,
            data_dir=self.data_dir,
            lock=self.lock
        )

        self.watcher = Watcher(self.scanner)

        self.display.show_success(
            "TamDan initialized successfully."
        )

    def add_folder(self):
        """Register a folder and create its baseline."""

        path = self.display.ask_folder_path()

        try:
            was_running = self.watcher.is_running()

            added = self.scanner.add_folder(path)

            if added:
                self.display.show_success(
                    "Folder added and initial baseline created."
                )

                if was_running:
                    self.watcher.restart()
            else:
                self.display.show_message(
                    "This folder is already monitored.",
                    "yellow"
                )

        except (ValueError, OSError) as error:
            self.display.show_error(str(error))

        except Exception as error:
            self.display.show_error(
                f"Could not add folder: {error}"
            )

    def remove_folder(self):
        """Remove a monitored folder."""

        folders = self.scanner.list_folders()
        self.display.show_folders(folders)

        if not folders:
            return

        path = self.display.ask_folder_path()

        if not any(
            os.path.normcase(path) == os.path.normcase(folder)
            for folder in folders
        ):
            self.display.show_error(
                "Folder is not registered."
            )
            return

        if not self.display.ask_confirmation(
            f"Remove monitoring for {path}?"
        ):
            self.display.show_message(
                "Operation cancelled.",
                "yellow"
            )
            return

        try:
            was_running = self.watcher.is_running()

            removed = self.scanner.remove_folder(path)

            if removed:
                if was_running:
                    self.watcher.restart()

                self.display.show_success(
                    "Folder removed successfully."
                )
            else:
                self.display.show_error(
                    "Could not remove folder."
                )

        except Exception as error:
            self.display.show_error(str(error))

    def list_folders(self):
        """Show all monitored folders."""

        folders = self.scanner.list_folders()
        self.display.show_folders(folders)

    def manual_scan(self):
        """Run a manual integrity scan."""

        try:
            self.display.show_message(
                "Scanning monitored folders...",
                "cyan"
            )

            summary, issues = self.scanner.scan_all()

            self.display.show_scan_results(
                summary,
                issues
            )

        except Exception as error:
            self.display.show_error(
                f"Scan failed: {error}"
            )

    def show_dashboard(self):
        """Show current file integrity information."""

        summary, issues = self.scanner.scan_all()

        self.display.show_summary(summary)
        self.display.show_alerts(
            self.scanner.get_alerts()
        )

    def show_logs(self):
        """Display recent application activity."""

        logs = self.db.get_logs(limit=30)
        self.display.show_activity_logs(logs)

    
    def handle_alert(self, alert):
        path = alert["path"]
        status = alert["status"]

        self.display.show_realtime_alert(alert)
        decision = self.display.ask_decision(path)

        with self.lock:
            if decision == "a":
                approved = self.checker.accept(path)

                if approved:
                    self.scanner.process_path(path)
                    self.display.show_success(
                        f"Change approved: {path}"
                    )
                else:
                    self.display.show_error(
                        "Could not approve this change. "
                        "The file may be locked or unavailable."
                    )

            elif decision == "r":
                self.checker.reject(path)
                self.display.show_message(
                    f"Change rejected: {path}",
                    "yellow"
                )

            else:
                self.display.show_message(
                    f"Skipped: {path}",
                    "yellow"
                )

    def realtime_monitoring(self):
        """Start real-time monitoring and handle alerts."""

        import msvcrt

        if not self.scanner.list_folders():
            self.display.show_error(
                "Add a folder before starting real-time monitoring."
            )
            return

        if self.watcher.is_running():
            self.display.show_message(
                "Real-time monitoring is already running.",
                "yellow"
            )
            return

        try:
            self.watcher.start()

            if not self.watcher.is_running():
                return

            self.display.show_message(
                "Monitoring is active. Press Q to stop.",
                "green"
            )

            # Remember which alerts have already been presented.
            handled = {}

            while self.watcher.is_running():

                alerts = self.scanner.get_alerts()

                for alert in alerts:

                    path = alert["path"]

                    alert_key = (
                        alert["status"],
                        alert["sha256"]
                    )

                    # Don't repeatedly ask about the same issue.
                    if handled.get(path) == alert_key:
                        continue

                    self.handle_alert(alert)

                    handled[path] = alert_key

                # Check for Q without blocking file monitoring.
                if msvcrt.kbhit():
                    key = msvcrt.getwch().lower()

                    if key == "q":
                        break

                time.sleep(0.2)

        except KeyboardInterrupt:
            self.display.show_message(
                "Monitoring interrupted.",
                "yellow"
            )

        except Exception as error:
            self.display.show_error(
                f"Monitoring error: {error}"
            )

        finally:
            self.watcher.stop()

    def run(self):
        """Run the main application menu."""

        try:
            self.initialize()

            while True:
                self.display.show_banner()

                option = self.display.show_menu()

                if option == "1":
                    self.add_folder()

                elif option == "2":
                    self.remove_folder()

                elif option == "3":
                    self.list_folders()

                elif option == "4":
                    self.manual_scan()

                elif option == "5":
                    self.show_dashboard()

                elif option == "6":
                    self.realtime_monitoring()

                elif option == "7":
                    self.show_logs()

                elif option == "0":
                    self.display.show_message(
                        "Closing TamDan...",
                        "cyan"
                    )
                    break

                self.display.pause()

        except KeyboardInterrupt:
            self.display.show_message(
                "\nApplication interrupted.",
                "yellow"
            )

        except Exception as error:
            self.display.show_error(
                f"Application error: {error}"
            )

        finally:
            self.shutdown()

    def shutdown(self):
        """Stop monitoring and close database safely."""

        if self.watcher and self.watcher.is_running():
            self.watcher.stop()

        if self.db:
            self.db.close()

        self.display.show_message(
            "TamDan closed.",
            "green"
        )


if __name__ == "__main__":
    app = TamDanApp()
    app.run()
