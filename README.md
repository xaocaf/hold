# hold

secure folder encryption for the desktop. pick or drop a folder, enter a password, done.

## why it's secure

- aes-256-gcm, authenticated, so a wrong password or any tampering is detected
- scrypt key derivation (128 mib, ~0.5s) makes password guessing slow and costly
- every file gets its own random salt and nonce, and its own hkdf subkey
- file and folder names are randomized, the real names and permissions are encrypted inside
- decrypting writes to a temp file first, nothing lands until the auth tag checks out
- writes are atomic and fsynced, the original is only removed after the encrypted copy is safe
- originals are overwritten with random data before deletion (best effort on ssds)
- symlinks are never followed, restored names can't escape the folder, nothing gets overwritten
- refuses drives, your home folder, and hold's own folder
- the ui is local only: per-launch csrf token, host checks, strict csp, folder paths come from the os dialog only
- minimum 12 character password

limits: it's only as strong as your password, and it hasn't had an independent audit.

## run

```
python setup.py
source env/bin/activate
python main.py
```

## test

```
python test.py
```

## build (windows only)

```
python setup.py build
```

## license

MIT, see [`LICENSE`](LICENSE). use it, change it, share it.

## author

[@xaocaf](https://xaocaf.github.io)
