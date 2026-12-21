
import base64
import hashlib
import hmac
import os
import secrets
import subprocess

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

CHUNK = 1024 * 1024   # read files 1 MB at a time


def _paths(key_dir):
    """ three key file"""
    return (os.path.join(key_dir, "hmac.key"),
            os.path.join(key_dir, "rsa_private.pem"),
            os.path.join(key_dir, "rsa_public.pem"))


def keys_exist(key_dir):
    #True if all three key files are already there.
    return all(os.path.exists(p) for p in _paths(key_dir))
def secure_dir(path):
    #Restrict a folder so only the current Windows user can open it.
    try:
        if os.name == "nt": # check os is window 
            user = os.environ.get("USERNAME")
            subprocess.run(
                ["icacls", path, "/inheritance:r", "/grant:r", f"{user}:(OI)(CI)F"],
                check=True, capture_output=True)
        else:
            os.chmod(path, 0o700)       
        return True
    except Exception:
        return False


class CryptoManager:
    

    
    def __init__(self, key_dir):
        self.key_dir = key_dir
        self.hmac_path, self.priv_path, self.pub_path = _paths(key_dir)
        os.makedirs(key_dir, exist_ok=True)
        if keys_exist(key_dir):
            self._load()
        else:
            secure_dir(key_dir)      # lock the folder first, then write the keys 
            self._create()
        self.public_key = self.private_key.public_key()

    def _create(self):
        # generate all keys and save them to file
        self.hmac_key = secrets.token_bytes(32)
        with open(self.hmac_path, "wb") as f:
            f.write(self.hmac_key)

        self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        with open(self.priv_path, "wb") as f:
            f.write(self.private_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()))
        with open(self.pub_path, "wb") as f:
            f.write(self.private_key.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo))

    def _load(self):
        #Later read the saved keys back.
        with open(self.hmac_path, "rb") as f:
            self.hmac_key = f.read()
        with open(self.priv_path, "rb") as f:
            self.private_key = serialization.load_pem_private_key(f.read(), password=None)

    def hash_file(self, path):
     
        sha = hashlib.sha256()
        mac = hmac.new(self.hmac_key, digestmod=hashlib.sha256)
        with open(path, "rb") as f:
            while True:
                chunk = f.read(CHUNK)
                if not chunk:
                    break
                sha.update(chunk)
                mac.update(chunk)
        return sha.hexdigest(), mac.hexdigest()

    @staticmethod
    def _pss():
       
        return padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                           salt_length=padding.PSS.MAX_LENGTH)

    def sign(self, data: bytes):
        
        sig = self.private_key.sign(data, self._pss(), hashes.SHA256())
        return base64.b64encode(sig).decode()

    def verify(self, data: bytes, signature_b64):
       
        try:
            self.public_key.verify(base64.b64decode(signature_b64), data,
                                   self._pss(), hashes.SHA256())
            return True
        except Exception:
            return False

    def mac_hex(self, data: bytes):
        
        return hmac.new(self.hmac_key, data, hashlib.sha256).hexdigest()