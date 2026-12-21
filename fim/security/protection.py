
import hmac
import hashlib


def _same(a, b):
    
    return hmac.compare_digest(str(a).encode(), str(b).encode())


class Protection:
    def __init__(self, db, crypto):
        self.db = db
        self.crypto = crypto

    @staticmethod
    def _sig_data(path, sha256):
       
        return f"{path}|{sha256}".encode("utf-8")

    @staticmethod
    def _mac_data(path, folder, sha256, file_hmac, size):
        
        return f"{path}|{folder}|{sha256}|{file_hmac}|{size}".encode("utf-8")

    def save_record(self, path, folder, sha256, file_hmac, size, commit=True):
       
        record = {
            "path": path,
            "folder": folder,
            "sha256": sha256,
            "hmac": file_hmac,
            "signature": self.crypto.sign(self._sig_data(path, sha256)),
            "record_mac": self.crypto.mac_hex(self._mac_data(path, folder, sha256, file_hmac, size)),
            "size": size,
        }
        self.db.upsert_record(record, commit=commit)
        return record

    def verify_record(self, record):
        sig_ok = self.crypto.verify(
            self._sig_data(record["path"], record["sha256"]), record["signature"])
        expected = self.crypto.mac_hex(self._mac_data(
            record["path"], record["folder"], record["sha256"], record["hmac"], record["size"]))
        return sig_ok and _same(expected, record["record_mac"])
    
    def _manifest_digest(self):
        
        lines = [f"F|{f}" for f in self.db.get_folders()]
        lines += [f"R|{r['path']}|{r['sha256']}|{r['hmac']}|{r['record_mac']}"
                  for r in self.db.all_records()]
        return hashlib.sha256("\n".join(lines).encode("utf-8")).digest()

    def update_manifest(self):
        digest = self._manifest_digest()
        self.db.set_meta("manifest_hmac", self.crypto.mac_hex(digest)) # store HMAC protection for the entire baseline
        self.db.set_meta("manifest_sig", self.crypto.sign(digest))     # store RSA signature for the entire baseline

    def verify_manifest(self):
       
        mh = self.db.get_meta("manifest_hmac")
        ms = self.db.get_meta("manifest_sig")
        if mh is None and ms is None:
            # Nothing signed yet: only valid if the baseline is completely empty.
            return not self.db.get_folders() and not self.db.all_records()
        digest = self._manifest_digest()
        return _same(self.crypto.mac_hex(digest), mh) and self.crypto.verify(digest, ms)