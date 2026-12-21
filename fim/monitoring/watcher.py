
import os
import threading

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from fim.monitoring.scanner import normalize_path, is_within


class MonitorEventHandler(FileSystemEventHandler):
    """Handle filesystem events and send them to the scanner."""

    def __init__(self, watcher):
        super().__init__()
        self.watcher = watcher

    def on_created(self, event):
        self.watcher.handle_event(event.src_path, event.is_directory)

    def on_modified(self, event):
        if not event.is_directory:
            self.watcher.handle_event(event.src_path, False)

    def on_deleted(self, event):
        self.watcher.handle_event(event.src_path, event.is_directory)

    def on_moved(self, event):
        self.watcher.handle_event(event.src_path, event.is_directory)

        if event.dest_path:
            self.watcher.handle_event(event.dest_path, event.is_directory)


class Watcher:
    """Manage real-time monitoring of all registered folders."""

    def __init__(self, scanner, debounce_seconds=0.5):
        self.scanner = scanner
        self.debounce_seconds = debounce_seconds

        self.observer = None
        self.handler = MonitorEventHandler(self)

        self.lock = threading.RLock()
        self.timers = {}
        self.running = False

    def _is_monitored(self, path):
        """Check whether a path belongs to a monitored folder."""
        path = normalize_path(path)

        return any(
            is_within(path, folder)
            for folder in self.scanner.list_folders()
        )

    def _cancel_timer(self, path):
        """Cancel an existing pending event for a path."""
        timer = self.timers.pop(path, None)

        if timer:
            timer.cancel()

    def handle_event(self, path, is_directory=False):
        """Receive a filesystem event and debounce it."""
        path = normalize_path(path)

        if not self._is_monitored(path):
            return

        with self.lock:
            self._cancel_timer(path)

            timer = threading.Timer(
                self.debounce_seconds,
                self._process_event,
                args=(path, is_directory)
            )

            timer.daemon = True
            self.timers[path] = timer
            timer.start()

    def _process_event(self, path, is_directory):
        """Process a filesystem event after the debounce delay."""
        with self.lock:
            self.timers.pop(path, None)

        if not self._is_monitored(path):
            return

        if is_directory:
            self._process_directory(path)
        else:
            self.scanner.process_path(path)

    def _process_directory(self, directory):
        """Process files inside a created, moved, or deleted directory."""
        directory = normalize_path(directory)

        if os.path.isdir(directory):
            # New or moved directory: check every file inside it.
            for root, dirs, files in os.walk(directory):
                for filename in files:
                    path = normalize_path(os.path.join(root, filename))
                    self.scanner.process_path(path)

        else:
            # Deleted or moved directory: check its old baseline records.
            for folder in self.scanner.list_folders():
                for path in self.scanner.db.records_for_folder(folder):
                    if is_within(path, directory):
                        self.scanner.process_path(path)

    def start(self):
        """Start watching all monitored folders."""
        with self.lock:
            if self.running:
                return

            folders = self.scanner.list_folders()

            if not folders:
                print("No folders are registered for monitoring.")
                return

            self.observer = Observer()

            for folder in folders:
                if os.path.isdir(folder):
                    self.observer.schedule(
                        self.handler,
                        folder,
                        recursive=True
                    )

            if not self.observer.emitters:
                print("No valid folders are available to watch.")
                self.observer = None
                return

            self.observer.start()
            self.running = True

        # Check current file status when monitoring starts.
        self.scanner.scan_all()

        print("Real-time monitoring started.")
        print("Press Ctrl+C to stop monitoring.")

    def stop(self):
        """Stop monitoring and clean up pending events."""
        with self.lock:
            if not self.running:
                return

            self.running = False

            for timer in self.timers.values():
                timer.cancel()

            self.timers.clear()

            observer = self.observer
            self.observer = None

        if observer:
            observer.stop()
            observer.join()

        print("Real-time monitoring stopped.")

    def restart(self):
        """Restart monitoring after folders are added or removed."""
        was_running = self.running

        if was_running:
            self.stop()
            self.start()

    def is_running(self):
        """Return whether monitoring is active."""
        return self.running
