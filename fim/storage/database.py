
import sqlite3
import threading
from datetime import datetime


class Database:
    def __init__(self, path):
        
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row      
        with self.lock:
            self.conn.executescript("""
                CREATE TABLE IF NOT EXISTS folders(
                    path TEXT PRIMARY KEY, added_at TEXT);
                CREATE TABLE IF NOT EXISTS baseline(
                    path TEXT PRIMARY KEY, folder TEXT, sha256 TEXT, hmac TEXT,
                    signature TEXT, record_mac TEXT, size INTEGER, baseline_time TEXT);
                CREATE TABLE IF NOT EXISTS meta(
                    key TEXT PRIMARY KEY, value TEXT);
                CREATE TABLE IF NOT EXISTS activity_log(
                    id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT,
                    event TEXT, path TEXT, details TEXT);
            """)
            self.conn.commit()

    @staticmethod
    def _now():
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

   
    def add_folder(self, path):
        with self.lock:
            self.conn.execute("INSERT OR IGNORE INTO folders VALUES(?,?)", (path, self._now()))
            self.conn.commit()

    def remove_folder(self, path):
        
        with self.lock:
            self.conn.execute("DELETE FROM baseline WHERE folder=?", (path,))
            self.conn.execute("DELETE FROM folders WHERE path=?", (path,))
            self.conn.commit()

    def get_folders(self):
        with self.lock:
            rows = self.conn.execute("SELECT path FROM folders ORDER BY path")
            return [r["path"] for r in rows]
     #  baseline records ,keys:path, folder, sha256, hmac, signature, record_mac, size
    def upsert_record(self, record, commit=True):
        
        with self.lock:
            self.conn.execute(
                "INSERT OR REPLACE INTO baseline"
                "(path, folder, sha256, hmac, signature, record_mac, size, baseline_time) "
                "VALUES(:path, :folder, :sha256, :hmac, :signature, :record_mac, :size, :baseline_time)",
                {**record, "baseline_time": self._now()})
            if commit:
                self.conn.commit()

    def get_record(self, path):
        
        with self.lock:
            row = self.conn.execute("SELECT * FROM baseline WHERE path=?", (path,)).fetchone()
            return dict(row) if row else None

    def delete_record(self, path):
        with self.lock:
            self.conn.execute("DELETE FROM baseline WHERE path=?", (path,))
            self.conn.commit()

    def all_records(self):
        
        with self.lock:
            rows = self.conn.execute("SELECT * FROM baseline ORDER BY path")
            return [dict(r) for r in rows]

    def records_for_folder(self, folder):
       
        with self.lock:
            rows = self.conn.execute("SELECT path FROM baseline WHERE folder=?", (folder,))
            return [r["path"] for r in rows]

    def commit(self):
        with self.lock:
            self.conn.commit()

    # metadata
    def get_meta(self, key):
        with self.lock:
            row = self.conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
            return row["value"] if row else None

    def set_meta(self, key, value):
        with self.lock:
            self.conn.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", (key, value))
            self.conn.commit()

    # activity log 
    def log(self, event, path="", details=""):
        with self.lock:
            self.conn.execute(
                "INSERT INTO activity_log(timestamp, event, path, details) VALUES(?,?,?,?)",
                (self._now(), event, path, details))
            self.conn.commit()

    def get_logs(self, limit=20):
        
        with self.lock:
            rows = self.conn.execute(
                "SELECT * FROM activity_log ORDER BY id DESC LIMIT ?", (limit,))
            return [dict(r) for r in rows]

    def close(self):
        with self.lock:
            self.conn.close()