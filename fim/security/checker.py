
import os
import time

from fim.constants import OK, MODIFIED, DELETED, NEW, INVALID
from fim.security.protection import _same

def _is_within(child, parent):
   
    c = os.path.normcase(child)
    p = os.path.normcase(parent).rstrip(os.sep)
    return c.startswith(p + os.sep)

class Checker:
    def __init__(self, db, crypto, protection):
        self.db = db
        self.crypto = crypto
        self.protection = protection

    def _hash(self, path):
       
        for _ in range(4):
            try:
                return self.crypto.hash_file(path)
            except FileNotFoundError:
                raise
            except OSError:
                time.sleep(0.3)
        return None

    def check_file(self, path):
       
        record = self.db.get_record(path)

        # 1. Does the file exist, and can we read it?
        result, exists = None, os.path.isfile(path)
        if exists:
            try:
                result = self._hash(path)
            except FileNotFoundError:        # vanished while we were reading it
                exists = False

        if not exists:
            return (DELETED, None) if record else (None, None)

        current_sha = result[0] if result else None

        # 2. Exists but is not in the baseline
        if record is None:
            return NEW, current_sha

        # 3. The stored record itself was tampered with
        if not self.protection.verify_record(record):
            return INVALID, current_sha

        # 4. File stays locked, so we cannot judge it now
        if result is None:
            return None, None

        # 5. Compare the file with the trusted record
        sha, mac = result
        if _same(sha, record["sha256"]) and _same(mac, record["hmac"]):
            return OK, sha
        return MODIFIED, sha

    def describe(self, path):
        
        record = self.db.get_record(path)
        info = {
            "baseline_sha": record["sha256"] if record else None,
            "baseline_size": record["size"] if record else None,
            "current_sha": None,
            "current_size": None,
        }
        if os.path.isfile(path):
            try:
                result = self._hash(path)
                if result:
                    info["current_sha"] = result[0]
                info["current_size"] = os.path.getsize(path)
            except OSError:
                pass
        return info
    def _folder_of(self, path):
        best = None
        for f in self.db.get_folders():
            if _is_within(path, f) and (best is None or len(f) > len(best)):
                best = f
        return best

    def accept(self, path, update_manifest=True):
       
        status, _ = self.check_file(path)

        if not os.path.isfile(path):
            if self.db.get_record(path) is None:
                return False                      # nothing to approve
            self.db.delete_record(path)
            self.db.log("APPROVED", path, "Deletion approved; removed from baseline")
        else:
            folder = self._folder_of(path)
            if folder is None:
                return False                      # not inside a monitored folder
            try:
                result = self._hash(path)
            except FileNotFoundError:
                return False
            if result is None:
                return False                      # file is locked right now
            sha, mac = result
            self.protection.save_record(path, folder, sha, mac, os.path.getsize(path))
            self.db.log("APPROVED", path,
                        f"Change ({status}) approved; baseline, HMAC and RSA signature regenerated")

        if update_manifest:
            self.protection.update_manifest()
        return True

    def reject(self, path):
        """REJECT: leave the baseline untouched, keep the file flagged, and log the decision."""
        status, _ = self.check_file(path)
        self.db.log("REJECTED", path, f"Change ({status}) rejected; file stays flagged")