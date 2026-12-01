"""Local key storage for Aegis signing keys.

- Location: $AEGIS_HOME (default ~/.aegis).
- Keys are created only by an explicit `aegis keygen`; a missing key is an
  error, never a silent new identity.
- Files are created atomically with mode 0600 (O_CREAT|O_EXCL), so they are
  never readable by others, even briefly, and never overwritten.
Keys are plaintext on disk; for production use the KMS backend (AEGIS_SIGNER=kms).
"""
import base64, datetime, hashlib, json, os


class KeyMissing(RuntimeError):
    pass


def home():
    return os.path.expanduser(os.environ.get("AEGIS_HOME", "~/.aegis"))


def path(name):
    return os.path.join(home(), name)


def write_new(name, record):
    p = path(name)
    os.makedirs(os.path.dirname(p), mode=0o700, exist_ok=True)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(record, f)
    return p


def load(name):
    p = path(name)
    if not os.path.exists(p):
        raise KeyMissing(f"no key at {p}; run `python -m aegis keygen` first")
    with open(p) as f:
        return json.load(f)


def b64(b):
    return base64.b64encode(bytes(b)).decode()


def unb64(s):
    return base64.b64decode(s)


def fp(pk):
    return hashlib.sha3_256(bytes(pk)).hexdigest()


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()
