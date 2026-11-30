# hold format
# files and folders get random names, the real name is stored encrypted inside
# key = scrypt(password, vault salt), each blob gets its own hkdf subkey, aes-256-gcm
import hmac
import itertools
import os
import secrets
import stat
import struct
import threading
from concurrent.futures import ThreadPoolExecutor

from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF, scrypt
from Crypto.Random import get_random_bytes

from lib import shred

VERSION = 1
KDF_SCRYPT = 1
SCRYPT_LOG2N, SCRYPT_R, SCRYPT_P = 17, 8, 1    # 128 mib, ~0.5s
WORKERS = None  # files at once, None picks by file size (set a number to force it)
MAX_LOG2N, MAX_R, MAX_P = 18, 8, 2             # max a file can ask for
MIN_PASSWORD_LEN = 12

FILE_MAGIC = b"HOLD"
VAULT_MAGIC = b"HOLV"
EXT = ".hold"
VAULT_FILE = ".hold-vault"
DIR_META = ".hold-dir"
TMP_PREFIX = ".hold-tmp-"
CHUNK = 1 << 20

_PARAMS = struct.Struct(">4sBBBBB16s")
_META = struct.Struct(">IH")             # mode, name length
SALT_LEN, NONCE_LEN, TAG_LEN, CHECK_LEN = 16, 12, 16, 32
HEADER_LEN = _PARAMS.size + SALT_LEN + NONCE_LEN
MAX_AUTH_FAILURES = 3


class HoldError(Exception):
    pass  # message is shown to the user


class WrongPassword(HoldError):
    pass


class AuthFailed(HoldError):
    pass


class Result:
    def __init__(self):
        self.files = 0
        self.folders = 0
        self.errors = []
        self.warnings = []
        self.skipped = []



class Progress:
    # read by the ui while a job runs in another thread
    def __init__(self):
        self.phase = "preparing"  # preparing, files, folders, done
        self.files_total = self.files_done = 0
        self.folders_total = self.folders_done = 0
        self.bytes_total = self.bytes_done = 0
        self._lock = threading.Lock()

    def start(self, files, folders):
        self.files_total = len(files)
        self.bytes_total = sum(size for *_, size in files)
        self.folders_total = len(folders)
        self.phase = "files"

    def add(self, n):
        with self._lock:
            self.bytes_done += n

    def file_done(self):
        with self._lock:
            self.files_done += 1

    def fraction(self):
        weight = 4096  # so empty files and folders still count
        total = self.bytes_total + (self.files_total + self.folders_total) * weight
        done = self.bytes_done + (self.files_done + self.folders_done) * weight
        return min(done / total, 1.0) if total else 0.0

    def snapshot(self):
        return {
            "phase": self.phase,
            "files_done": self.files_done, "files_total": self.files_total,
            "folders_done": self.folders_done, "folders_total": self.folders_total,
            "fraction": round(self.fraction(), 4),
        }


def _size(path):
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


class Keyring:
    # caches the slow scrypt result per salt

    def __init__(self, password):
        self._password = password.encode("utf-8")
        self._masters = {}
        self._lock = threading.Lock()

    def master(self, salt, log2n, r, p):
        if not (10 <= log2n <= MAX_LOG2N and 1 <= r <= MAX_R and 1 <= p <= MAX_P):
            raise HoldError("unsupported key-derivation parameters")
        key = (salt, log2n, r, p)
        with self._lock:  # one scrypt per salt, even with many threads
            if key not in self._masters:
                self._masters[key] = scrypt(self._password, salt, 32, N=1 << log2n, r=r, p=p)
            return self._masters[key]


def _subkey(master, salt, label):
    return HKDF(master, 32, salt, SHA256, context=label)


def _parse_params(raw, magic):
    if len(raw) < _PARAMS.size:
        raise HoldError("not a hold file")
    found, version, kdf, log2n, r, p, salt = _PARAMS.unpack(raw[:_PARAMS.size])
    if found != magic:
        raise HoldError("not a hold file")
    if version != VERSION or kdf != KDF_SCRYPT:
        raise HoldError("made by an unsupported hold version")
    return salt, log2n, r, p


class Vault:
    def __init__(self, keyring, salt, log2n=SCRYPT_LOG2N, r=SCRYPT_R, p=SCRYPT_P):
        self.salt = salt
        self.params = (log2n, r, p)
        self.master = keyring.master(salt, log2n, r, p)

    def header(self, magic):
        return _PARAMS.pack(magic, VERSION, KDF_SCRYPT, *self.params, self.salt)

    def check_value(self):
        key = _subkey(self.master, b"", b"hold-v1-verify")
        return hmac.new(key, self.header(VAULT_MAGIC), "sha256").digest()


def _read_vault(root, keyring):
    path = os.path.join(root, VAULT_FILE)
    if not os.path.lexists(path):
        return None
    if os.path.islink(path) or not os.path.isfile(path):
        raise HoldError(f"'{VAULT_FILE}' here is not a hold vault header")
    with open(path, "rb") as f:
        raw = f.read(_PARAMS.size + CHECK_LEN + 1)
    try:
        salt, log2n, r, p = _parse_params(raw, VAULT_MAGIC)
    except HoldError:
        raise HoldError(f"'{VAULT_FILE}' here is not a hold vault header") from None
    if len(raw) != _PARAMS.size + CHECK_LEN:
        raise HoldError("the vault header is corrupt")
    vault = Vault(keyring, salt, log2n, r, p)
    if not hmac.compare_digest(raw[_PARAMS.size:], vault.check_value()):
        raise WrongPassword("incorrect password (nothing was changed)")
    return vault


def _create_vault(root, keyring):
    vault = Vault(keyring, get_random_bytes(SALT_LEN))
    tmp = _TempFile(root)
    try:
        tmp.write(vault.header(VAULT_MAGIC) + vault.check_value())
        tmp.commit(os.path.join(root, VAULT_FILE))
    except BaseException:
        tmp.discard()
        raise
    return vault



def _fsync_dir(path):
    if os.name != "posix":
        return
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


_names_lock = threading.Lock()  # check-then-rename must not race between threads


def _place(src, dst):
    # move without ever overwriting dst
    try:
        os.link(src, dst)
    except FileExistsError:
        raise
    except OSError:  # no hard links (fat, some shares)
        with _names_lock:
            if os.path.lexists(dst):
                raise FileExistsError(dst) from None
            os.rename(src, dst)
        return
    os.remove(src)


def _rename_dir(src, dst):
    with _names_lock:
        if os.path.lexists(dst):
            raise FileExistsError(dst)
        os.rename(src, dst)


def _candidates(name):
    yield name
    stem, ext = os.path.splitext(name)
    for i in itertools.count(1):
        yield f"{stem} (restored {i}){ext}"


def _random_name(directory, suffix=""):
    while True:
        name = secrets.token_hex(10) + suffix
        if not os.path.lexists(os.path.join(directory, name)):
            return name


class _TempFile:
    # written fully, then moved into place

    def __init__(self, directory):
        self.directory = directory
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        while True:
            self.path = os.path.join(directory, TMP_PREFIX + secrets.token_hex(8))
            try:
                fd = os.open(self.path, flags, 0o600)
                break
            except FileExistsError:
                continue
        self.fh = os.fdopen(fd, "wb")

    def write(self, data):
        self.fh.write(data)

    def _finish(self):
        self.fh.flush()
        os.fsync(self.fh.fileno())
        self.fh.close()

    def commit(self, final_path):
        self._finish()
        _place(self.path, final_path)
        _fsync_dir(self.directory)

    def commit_unique(self, name):
        self._finish()
        for candidate in _candidates(name):
            try:
                _place(self.path, os.path.join(self.directory, candidate))
                break
            except FileExistsError:
                continue
        _fsync_dir(self.directory)
        return candidate

    def discard(self):
        if not self.fh.closed:
            self.fh.close()
        try:
            os.remove(self.path)
        except FileNotFoundError:
            pass



def _read_exact(f, n):
    data = f.read(n)
    if len(data) != n:
        raise AuthFailed("file is truncated or corrupt")
    return data


def _has_magic(path, magic=FILE_MAGIC):
    signature = magic + bytes([VERSION, KDF_SCRYPT])
    try:
        with open(path, "rb") as f:
            return f.read(len(signature)) == signature
    except OSError:
        return False


def _is_blob(path):
    return os.path.isfile(path) and not _is_link(path) and _has_magic(path)


def seal_blob(vault, out, name, mode, src=None, tick=None):
    blob_salt, nonce = get_random_bytes(SALT_LEN), get_random_bytes(NONCE_LEN)
    header = vault.header(FILE_MAGIC) + blob_salt + nonce
    key = _subkey(vault.master, blob_salt, b"hold-v1-file")
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=TAG_LEN)
    cipher.update(header)
    out.write(header)
    out.write(cipher.encrypt(_META.pack(mode, len(name)) + name))
    if src is not None:
        for chunk in iter(lambda: src.read(CHUNK), b""):
            out.write(cipher.encrypt(chunk))
            if tick:
                tick(len(chunk))
    out.write(cipher.digest())


def open_blob(keyring, path, out=None, tick=None):
    # out is only trustworthy if this returns without raising
    with open(path, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        header = f.read(HEADER_LEN)
        salt, log2n, r, p = _parse_params(header, FILE_MAGIC)
        if len(header) != HEADER_LEN or size < HEADER_LEN + _META.size + TAG_LEN:
            raise AuthFailed("file is truncated or corrupt")
        blob_salt = header[_PARAMS.size:_PARAMS.size + SALT_LEN]
        nonce = header[-NONCE_LEN:]
        key = _subkey(keyring.master(salt, log2n, r, p), blob_salt, b"hold-v1-file")
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=TAG_LEN)
        cipher.update(header)

        remaining = size - HEADER_LEN - TAG_LEN
        mode, name_len = _META.unpack(cipher.decrypt(_read_exact(f, _META.size)))
        remaining -= _META.size
        if name_len > remaining:
            raise AuthFailed("wrong password, or the file was modified")
        name = cipher.decrypt(_read_exact(f, name_len))
        remaining -= name_len
        if remaining and out is None:
            raise AuthFailed("wrong password, or the file was modified")
        while remaining:
            chunk = _read_exact(f, min(CHUNK, remaining))
            out.write(cipher.decrypt(chunk))
            remaining -= len(chunk)
            if tick:
                tick(len(chunk))
        try:
            cipher.verify(_read_exact(f, TAG_LEN))
        except ValueError:
            raise AuthFailed("wrong password, or the file was modified") from None
    return name, mode & 0o777


_WINDOWS = os.name == "nt"
_JUNCTION_TAG = 0xA0000003


def _is_junction(path):
    if hasattr(os.path, "isjunction"):
        return os.path.isjunction(path)
    try:
        return getattr(os.lstat(path), "st_reparse_tag", 0) == _JUNCTION_TAG
    except OSError:
        return False


def _is_link(path):
    return os.path.islink(path) or _is_junction(path)


def _walk(root, bottom_up=False):
    # like os.walk but never goes into junctions (os.walk does on windows)
    entries = []
    for dirpath, dirnames, filenames in os.walk(root):
        entries.append((dirpath, list(dirnames), filenames))
        dirnames[:] = [d for d in dirnames if not _is_junction(os.path.join(dirpath, d))]
    return entries[::-1] if bottom_up else entries


def _safe_component(raw):
    # no paths, just one name
    name = os.fsdecode(raw)
    bad = {"/", "\x00", os.sep} | ({os.altsep} if os.altsep else set())
    if _WINDOWS:
        bad.update({":", "\\"})  # drive letters, data streams, paths
    if name in ("", ".", "..") or any(ch in name for ch in bad):
        raise HoldError("stored name is invalid")
    return name



def validate_password(password):
    if not isinstance(password, str) or len(password) < MIN_PASSWORD_LEN:
        raise HoldError(f"password must be at least {MIN_PASSWORD_LEN} characters")


def validate_target(directory):
    if not isinstance(directory, str) or not os.path.isdir(directory):
        raise HoldError("directory not found")
    path = os.path.realpath(directory)
    if os.path.dirname(path) == path:
        raise HoldError("refusing to process an entire drive")
    if path == os.path.realpath(os.path.expanduser("~")):
        raise HoldError("refusing to process your whole home folder; pick a subfolder")
    app_dir = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir))
    if app_dir == path or app_dir.startswith(path + os.sep):
        raise HoldError("refusing to process the folder that contains hold itself")
    return path


def _describe(error):
    if isinstance(error, HoldError):
        return str(error)
    if isinstance(error, OSError) and error.strerror:
        return error.strerror.lower()
    return "unexpected error"



def _encrypt_file(vault, path, tick=None):
    directory, name = os.path.split(path)
    mode = stat.S_IMODE(os.stat(path).st_mode) & 0o777
    tmp = _TempFile(directory)
    try:
        with open(path, "rb") as src:
            seal_blob(vault, tmp, os.fsencode(name), mode, src, tick)
        tmp.commit(os.path.join(directory, _random_name(directory, EXT)))
    except BaseException:
        tmp.discard()
        raise
    try:
        return shred.destroy(path)
    except OSError as e:
        raise HoldError(f"encrypted, but the original could not be deleted ({_describe(e)})") from None


def _encrypt_dir_name(vault, path):
    parent, name = os.path.split(path)
    mode = stat.S_IMODE(os.stat(path).st_mode) & 0o777
    meta = os.path.join(path, DIR_META)
    if os.path.lexists(meta):
        raise HoldError(f"contains an item named {DIR_META}")
    tmp = _TempFile(path)
    try:
        seal_blob(vault, tmp, os.fsencode(name), mode)
        tmp.commit(meta)
    except BaseException:
        tmp.discard()
        raise
    try:
        _rename_dir(path, os.path.join(parent, _random_name(parent)))
    except OSError:
        os.remove(meta)
        raise
    _fsync_dir(parent)


def _auto_workers(files):
    # measured on an ssd: small files spend their time waiting on fsync so many threads
    # overlap that, big files are limited by disk speed so threads stop helping
    average = sum(size for *_, size in files) / max(len(files), 1)
    if average < 1 << 20:
        return 32
    if average < 64 << 20:
        return 8
    return 2


def _run_files(files, work, progress, workers=None):
    # does work(path, tick) for each file on a few threads, yields (rel, value, error) in order
    def one(item):
        path, rel, size = item
        ticked = 0

        def tick(n):
            nonlocal ticked
            ticked += n
            progress.add(n)

        try:
            return rel, work(path, tick), None
        except (OSError, HoldError) as e:
            return rel, None, e
        finally:
            progress.add(max(0, size - ticked))
            progress.file_done()

    workers = workers or WORKERS or _auto_workers(files)
    if workers == 1 or len(files) < 2:
        yield from map(one, files)
        return
    with ThreadPoolExecutor(max_workers=workers) as pool:
        yield from pool.map(one, files)


def encrypt_directory(directory, password, progress=None):
    progress = progress or Progress()
    root = validate_target(directory)
    validate_password(password)
    keyring = Keyring(password)
    # existing vault must use the same password
    vault = _read_vault(root, keyring) or _create_vault(root, keyring)
    result = Result()
    entries = _walk(root)

    files = []
    for dirpath, _, filenames in entries:
        for fname in filenames:
            path = os.path.join(dirpath, fname)
            rel = os.path.relpath(path, root)
            if fname.startswith(TMP_PREFIX) or (dirpath == root and fname == VAULT_FILE):
                continue
            if _is_link(path):
                result.skipped.append(f"{rel}: link or junction, left untouched")
                continue
            if not os.path.isfile(path):
                result.skipped.append(f"{rel}: not a regular file, left untouched")
                continue
            if (fname.endswith(EXT) or fname == DIR_META) and _has_magic(path):
                continue  # already encrypted
            files.append((path, rel, _size(path)))

    # bottom up so children are renamed before parents
    folders = []
    for dirpath, dirnames, _ in reversed(entries):
        for dname in dirnames:
            path = os.path.join(dirpath, dname)
            rel = os.path.relpath(path, root)
            if _is_link(path):
                result.skipped.append(f"{rel}: link or junction, left untouched")
            elif not _is_blob(os.path.join(path, DIR_META)):
                folders.append((path, rel))

    progress.start(files, folders)
    work = lambda path, tick: _encrypt_file(vault, path, tick)
    for rel, warning, error in _run_files(files, work, progress):
        if error:
            result.errors.append(f"{rel}: {_describe(error)}")
            continue
        result.files += 1
        if warning:
            result.warnings.append(f"{rel}: {warning}")

    progress.phase = "folders"
    for path, rel in folders:
        try:
            _encrypt_dir_name(vault, path)
            result.folders += 1
        except (OSError, HoldError) as e:
            result.errors.append(f"{rel}/: {_describe(e)}")
        finally:
            progress.folders_done += 1
    progress.phase = "done"
    return result


def _decrypt_file(keyring, path, tick=None):
    directory = os.path.dirname(path)
    tmp = _TempFile(directory)
    try:
        raw_name, mode = open_blob(keyring, path, tmp, tick)
        restored = tmp.commit_unique(_safe_component(raw_name))
    except BaseException:
        tmp.discard()
        raise
    try:
        os.chmod(os.path.join(directory, restored), mode)
    except OSError:
        pass
    os.remove(path)


def _restore_dir(parent, path, name, result, rel):
    for candidate in _candidates(name):
        target = os.path.join(parent, candidate)
        try:
            _rename_dir(path, target)
            break
        except FileExistsError:
            continue
    if candidate != name:
        result.warnings.append(f"{rel}/: restored as '{candidate}' because '{name}' already exists")
    return target


def decrypt_directory(directory, password, progress=None):
    progress = progress or Progress()
    root = validate_target(directory)
    if not isinstance(password, str) or not password:
        raise HoldError("enter the password")
    keyring = Keyring(password)
    vault = _read_vault(root, keyring)  # wrong password stops here
    result = Result()
    auth_failures = 0
    entries = _walk(root)

    files = []
    for dirpath, _, filenames in entries:
        for fname in filenames:
            path = os.path.join(dirpath, fname)
            if not fname.endswith(EXT) or fname.startswith(TMP_PREFIX) or _is_link(path):
                continue
            if not _has_magic(path):
                continue  # plain .hold file, not ours
            files.append((path, os.path.relpath(path, root), _size(path)))

    folders = []
    for dirpath, dirnames, _ in reversed(entries):
        for dname in dirnames:
            path = os.path.join(dirpath, dname)
            if not _is_link(path):
                folders.append((dirpath, path, dname, os.path.relpath(path, root)))

    progress.start(files, folders)

    def work(path, tick):
        _decrypt_file(keyring, path, tick)

    def record(rel, _, error):
        nonlocal auth_failures
        if isinstance(error, AuthFailed):
            auth_failures += 1
            result.errors.append(f"{rel}: {error}")
        elif error:
            result.errors.append(f"{rel}: {_describe(error)}")
        else:
            result.files += 1

    pending = files
    if vault is None:
        # nothing checked the password yet, so go one file at a time until one works
        while pending and result.files == 0:
            for item in _run_files(pending[:1], work, progress, workers=1):
                record(*item)
            pending = pending[1:]
            if result.files == 0 and auth_failures >= MAX_AUTH_FAILURES:
                raise WrongPassword("incorrect password (nothing was changed)")
    for item in _run_files(pending, work, progress):
        record(*item)

    if result.files == 0 and auth_failures and auth_failures == len(result.errors):
        raise WrongPassword("incorrect password (nothing was changed)")

    progress.phase = "folders"
    for dirpath, path, dname, rel in folders:
        meta = os.path.join(path, DIR_META)
        try:
            if _is_blob(meta):
                raw_name, mode = open_blob(keyring, meta)
                target = _restore_dir(dirpath, path, _safe_component(raw_name), result, rel)
                os.remove(os.path.join(target, DIR_META))
                try:
                    os.chmod(target, mode)
                except OSError:
                    pass
                result.folders += 1
        except (OSError, HoldError) as e:
            result.errors.append(f"{rel}/: {_describe(e)}")
        finally:
            progress.folders_done += 1

    if vault is not None and not result.errors:
        os.remove(os.path.join(root, VAULT_FILE))
    progress.phase = "done"
    return result


def crypter(mode, directory, password, progress=None):
    if mode == "encrypt":
        return encrypt_directory(directory, password, progress)
    if mode == "decrypt":
        return decrypt_directory(directory, password, progress)
    raise HoldError("unknown mode")
