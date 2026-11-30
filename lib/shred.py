# overwrite then delete, best effort (ssds and snapshots can keep old copies)
import os
import stat
import sys

CHUNK = 1 << 20


def destroy(path):
    # returns a warning or None
    warning = None
    try:
        st = os.lstat(path)
        if st.st_nlink > 1:
            warning = ("has other hard links, so it was deleted without overwriting; "
                       "its plaintext is still reachable through those links")
        else:
            if not os.access(path, os.W_OK):
                os.chmod(path, stat.S_IMODE(st.st_mode) | stat.S_IWUSR)
            with open(path, "r+b") as f:
                remaining = st.st_size
                while remaining:
                    n = min(CHUNK, remaining)
                    f.write(os.urandom(n))
                    remaining -= n
                f.flush()
                os.fsync(f.fileno())
    except OSError as e:
        warning = f"could not overwrite the original before deleting it ({e.strerror or e})"
    os.remove(path)
    return warning


if __name__ == "__main__":
    if len(sys.argv) != 2 or not os.path.isfile(sys.argv[1]):
        print("usage: python -m lib.shred FILE")
        sys.exit(1)
    note = destroy(sys.argv[1])
    print(f"warning: {note}" if note else "overwritten and deleted.")
