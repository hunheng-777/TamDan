
import os


# Store folders that user wants to monitor
monitored_folders = []


def add_folder(path):
    """Add an existing folder to the monitoring list."""

    # Check whether the folder exists
    if not os.path.isdir(path):
        print(f"Error: Folder does not exist: {path}")
        return

    # Get the absolute path
    path = os.path.abspath(path)

    # Prevent duplicate folders
    if path in monitored_folders:
        print("This folder is already being monitored.")
        return

    # Add folder to the list
    monitored_folders.append(path)

    print(f"Folder added successfully: {path}")


def list_folders():
    """Display all folders being monitored."""

    if not monitored_folders:
        print("No folders are currently being monitored.")
        return

    print("\nMonitored Folders:")

    for index, folder in enumerate(monitored_folders, start=1):
        print(f"{index}. {folder}")

def remove_folder(path):
    """Remove a folder from the monitoring list."""

    path = os.path.abspath(path)

    if path not in monitored_folders:
        print("Error: This folder is not being monitored.")
        return

    monitored_folders.remove(path)

    print(f"Folder removed successfully: {path}")

def scan_folder(path):
    """Find all files inside a folder and its subfolders."""

    if not os.path.isdir(path):
        print(f"Error: Folder does not exist: {path}")
        return []

    files = []

    # Scan the folder and all subfolders
    for root, directories, filenames in os.walk(path):
        for filename in filenames:
            file_path = os.path.join(root, filename)
            files.append(file_path)

    return files


def scan_all():
    """Scan all monitored folders."""

    if not monitored_folders:
        print("No folders are currently being monitored.")
        return

    print("\nStarting file scan...")

    total_files = 0

    for folder in monitored_folders:
        print(f"\nScanning: {folder}")

        files = scan_folder(folder)

        for file_path in files:
            print(f"  [FILE] {file_path}")

        total_files += len(files)

    print("\nScan completed!")
    print(f"Total files found: {total_files}")
