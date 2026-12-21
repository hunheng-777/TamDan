
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.prompt import Prompt


class Display:
    """Handle all terminal output and user input."""

    # TamDan color palette
    MAROON = "#7D191B"
    BURGUNDY = "#4D0F10"
    ROSE = "#C88D8D"

    EMERALD = "#16A34A"
    MARIGOLD = "#F5B82E"
    CORAL = "#EF473A"
    SKY_BLUE = "#2E90FA"

    def __init__(self):
        self.console = Console()

    def show_banner(self):
        self.console.clear()

        self.console.print(
            Panel(
                "[bold white]TamDan[/bold white]\n"
                "[#C88D8D]File Integrity & Tampering Detection System[/#C88D8D]",
                border_style=self.MAROON,
                style=f"on {self.BURGUNDY}",
                padding=(1, 4)
            )
        )

    def show_menu(self):
        table = Table(
            title="[bold #C88D8D]MAIN MENU[/bold #C88D8D]",
            show_header=False,
            border_style=self.MAROON,
            expand=True
        )

        table.add_column("Option", style=f"bold {self.ROSE}", width=10)
        table.add_column("Action", style="white")

        options = [
            ("1", "Add a folder to monitoring"),
            ("2", "Remove a monitored folder"),
            ("3", "List monitored folders"),
            ("4", "Run manual file scan"),
            ("5", "View dashboard and current alerts"),
            ("6", "Start real-time monitoring"),
            ("7", "View activity logs"),
            ("0", "Exit application"),
        ]

        for number, description in options:
            table.add_row(number, description)

        self.console.print(table)

        return Prompt.ask(
            f"[bold {self.ROSE}]Choose an option[/bold {self.ROSE}]",
            choices=["0", "1", "2", "3", "4", "5", "6", "7"]
        )

    def show_message(self, message, style="white"):
        self.console.print(f"[{style}]{message}[/{style}]")

    def show_error(self, message):
        self.console.print(
            Panel(
                f"[bold {self.CORAL}]{message}[/bold {self.CORAL}]",
                title="[bold]ERROR[/bold]",
                border_style=self.CORAL
            )
        )

    def show_success(self, message):
        self.console.print(
            f"[bold {self.EMERALD}]SUCCESS:[/bold {self.EMERALD}] {message}"
        )

    def show_folders(self, folders):
        self.console.print(
            f"\n[bold {self.ROSE}]MONITORED FOLDERS[/bold {self.ROSE}]"
        )

        if not folders:
            self.show_message("No folders are currently monitored.", self.MARIGOLD)
            return

        table = Table(border_style=self.MAROON)
        table.add_column("No.", style=self.ROSE, justify="center")
        table.add_column("Folder Path", style="white")

        for index, folder in enumerate(folders, start=1):
            table.add_row(str(index), str(folder))

        self.console.print(table)

    def show_summary(self, summary):
        table = Table(
            title="[bold #C88D8D]FILE INTEGRITY DASHBOARD[/bold #C88D8D]",
            border_style=self.MAROON,
            expand=True
        )

        table.add_column("Category", style="white")
        table.add_column("Count", justify="center", style="bold")

        table.add_row("Total Files", str(summary.get("total", 0)))
        table.add_row(
            f"[{self.EMERALD}]Safe[/{self.EMERALD}]",
            str(summary.get("ok", 0))
        )
        table.add_row(
            f"[{self.MARIGOLD}]Modified[/{self.MARIGOLD}]",
            str(summary.get("modified", 0))
        )
        table.add_row(
            f"[{self.CORAL}]Deleted[/{self.CORAL}]",
            str(summary.get("deleted", 0))
        )
        table.add_row(
            f"[{self.SKY_BLUE}]New[/{self.SKY_BLUE}]",
            str(summary.get("new", 0))
        )
        table.add_row(
            f"[{self.ROSE}]Invalid Baseline[/{self.ROSE}]",
            str(summary.get("invalid", 0))
        )

        self.console.print(table)

        manifest_ok = summary.get("manifest_ok")

        if manifest_ok is True:
            self.show_message("Baseline manifest: VALID", self.EMERALD)
        elif manifest_ok is False:
            self.show_message("Baseline manifest: INVALID", self.CORAL)

    def show_scan_results(self, summary, issues):
        self.console.print(
            Panel(
                "[bold white]Manual Scan Completed[/bold white]",
                border_style=self.MAROON
            )
        )

        self.show_summary(summary)

        if not issues:
            self.show_message(
                "No file integrity issues detected.",
                self.EMERALD
            )
            return

        table = Table(
            title="[bold]DETECTED FILE ISSUES[/bold]",
            border_style=self.CORAL,
            expand=True
        )

        table.add_column("Status", style="bold")
        table.add_column("File Path", overflow="fold")

        status_styles = {
            "Modified": self.MARIGOLD,
            "Deleted": self.CORAL,
            "New": self.SKY_BLUE,
            "Baseline Invalid": self.ROSE
        }

        for path, status in issues:
            style = status_styles.get(status, "white")
            table.add_row(
                f"[{style}]{status}[/{style}]",
                str(path)
            )

        self.console.print(table)

    def show_alerts(self, alerts):
        self.console.print(
            f"\n[bold {self.CORAL}]CURRENT FILE ALERTS[/bold {self.CORAL}]"
        )

        if not alerts:
            self.show_message("No active alerts.", self.EMERALD)
            return

        table = Table(border_style=self.CORAL, expand=True)
        table.add_column("Status", style="bold")
        table.add_column("File Path", overflow="fold")

        status_styles = {
            "Modified": self.MARIGOLD,
            "Deleted": self.CORAL,
            "New": self.SKY_BLUE,
            "Baseline Invalid": self.ROSE
        }

        for alert in alerts:
            status = alert.get("status", "Unknown")
            path = alert.get("path", "Unknown")
            style = status_styles.get(status, "white")

            table.add_row(
                f"[{style}]{status}[/{style}]",
                str(path)
            )

        self.console.print(table)

    def show_realtime_alert(self, alert):
        status = alert.get("status", "Unknown")
        path = alert.get("path", "Unknown")

        self.console.print("\a")

        self.console.print(
            Panel(
                f"[bold {self.CORAL}]ALERT: {status.upper()}[/bold {self.CORAL}]\n\n"
                f"[white]File: {path}[/white]\n\n"
                f"[{self.MARIGOLD}]An unexpected file change was detected.[/{self.MARIGOLD}]",
                title="[bold]TAMDAN SECURITY ALERT[/bold]",
                border_style=self.CORAL,
                padding=(1, 2)
            )
        )

    def ask_decision(self, path):
        self.console.print(
            Panel(
                f"[white]File:[/white] {path}\n\n"
                f"[{self.EMERALD}]A[/] - Approve the change and update baseline\n"
                f"[{self.CORAL}]R[/] - Reject the change and keep it flagged\n"
                f"[{self.MARIGOLD}]S[/] - Skip for now",
                title="FILE CHANGE DECISION",
                border_style=self.ROSE
            )
        )

        return Prompt.ask(
            "Your decision",
            choices=["a", "r", "s"],
            default="s"
        )

    def show_activity_logs(self, logs):
        self.console.print(
            f"\n[bold {self.ROSE}]RECENT ACTIVITY LOGS[/bold {self.ROSE}]"
        )

        if not logs:
            self.show_message("No activity records found.", self.MARIGOLD)
            return

        table = Table(border_style=self.MAROON, expand=True)

        table.add_column("Timestamp", style=self.ROSE)
        table.add_column("Event", style=self.SKY_BLUE)
        table.add_column("Path", overflow="fold")
        table.add_column("Details", overflow="fold")

        for entry in logs:
            table.add_row(
                str(entry.get("timestamp", "")),
                str(entry.get("event", "")),
                str(entry.get("path", "")),
                str(entry.get("details", ""))
            )

        self.console.print(table)

    def ask_folder_path(self):
        return Prompt.ask("Enter the folder path").strip().strip('"')

    def ask_confirmation(self, message):
        answer = Prompt.ask(
            f"{message} (y/n)",
            choices=["y", "n"],
            default="n"
        )
        return answer == "y"

    def pause(self):
        Prompt.ask("\nPress Enter to continue", default="")
