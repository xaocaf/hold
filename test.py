# tests, run with: python test.py
import hashlib
import json
import os
import random
import re
import shutil
import stat
import string
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF, scrypt

import lib.aes as aes

PASSWORD = "correct horse battery staple"
MARKER = b"HOLD-PLAINTEXT-MARKER"
RANDOM_NAME = re.compile(r"^[0-9a-f]{20}$")
RANDOM_FILE = re.compile(r"^[0-9a-f]{20}\.hold$")


def snapshot(root):
    out = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for name in dirnames + filenames:
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root)
            st = os.lstat(path)
            if stat.S_ISLNK(st.st_mode):
                out[rel] = ("link", os.readlink(path))
            elif stat.S_ISDIR(st.st_mode):
                out[rel] = ("dir", stat.S_IMODE(st.st_mode))
            else:
                with open(path, "rb") as f:
                    out[rel] = ("file", stat.S_IMODE(st.st_mode), hashlib.sha256(f.read()).hexdigest())
    return out


def write(path, data=b"", mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)
    if mode is not None:
        os.chmod(path, mode)


class TempDirTest(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp(prefix="hold-test-")
        self.root = os.path.join(self.base, "vault")
        os.makedirs(self.root)

    def tearDown(self):
        for dirpath, dirnames, filenames in os.walk(self.base):
            for name in dirnames + filenames:
                p = os.path.join(dirpath, name)
                if not os.path.islink(p):
                    os.chmod(p, 0o700)
        shutil.rmtree(self.base)


class KnownAnswerTests(unittest.TestCase):

    def test_aes_gcm(self):  # gcm spec case 2
        c = AES.new(bytes(16), AES.MODE_GCM, nonce=bytes(12))
        ct, tag = c.encrypt_and_digest(bytes(16))
        self.assertEqual(ct.hex(), "0388dace60b6a392f328c2b971b2fe78")
        self.assertEqual(tag.hex(), "ab6e47d42cec13bdf53a67b21257bddf")

    def test_hkdf_sha256(self):  # rfc 5869 case 1
        okm = HKDF(bytes([0x0B] * 22), 42, bytes(range(13)), SHA256, context=bytes(range(0xF0, 0xFA)))
        self.assertEqual(okm.hex(), "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                                    "34007208d5b887185865")

    def test_scrypt(self):  # rfc 7914
        dk = scrypt(b"password", b"NaCl", 64, N=1024, r=8, p=16)
        self.assertEqual(dk.hex(), "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162"
                                   "2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640")


class RoundTripTests(TempDirTest):
    def build_tree(self):
        r = self.root
        write(f"{r}/notes.txt", MARKER + b" notes")
        write(f"{r}/notes.hold.txt", MARKER + b" draft")  # old bug
        write(f"{r}/x", MARKER + b" x")
        write(f"{r}/x.hold", MARKER + b" not a hold file")  # old bug
        write(f"{r}/empty.bin")
        write(f"{r}/big.bin", os.urandom(3 * (1 << 20) + 17) + MARKER)
        write(f"{r}/readonly.txt", MARKER, mode=0o444)
        write(f"{r}/private.txt", MARKER, mode=0o600)
        write(f"{r}/{'L' * 200}.txt", MARKER)
        write(f"{r}/фото 📷/img.jpg", MARKER)
        write(f"{r}/<img src=x onerror=alert(1)>/a.txt", MARKER)
        write(f"{r}/backups.hold/report.pdf", MARKER)  # old bug
        write(f"{r}/a/b/c/deep.txt", MARKER)
        write(f"{r}/{'D' * 200}/inner.txt", MARKER)
        os.makedirs(f"{r}/empty_dir")
        os.chmod(f"{r}/a", 0o750)
        write(f"{self.base}/outside.txt", MARKER + b" outside")
        os.makedirs(f"{self.base}/outside_dir")
        os.symlink(f"{self.base}/outside.txt", f"{r}/link_to_file")
        os.symlink(f"{self.base}/outside_dir", f"{r}/link_to_dir")

    def test_round_trip_restores_everything(self):
        self.build_tree()
        before = snapshot(self.root)

        res = aes.crypter("encrypt", self.root, PASSWORD)
        self.assertEqual(res.errors, [])
        self.assertEqual(res.files, 14)
        self.assertEqual(res.folders, 8)
        self.assertEqual(len(res.skipped), 2)

        res = aes.crypter("decrypt", self.root, PASSWORD)
        self.assertEqual(res.errors, [])
        self.assertEqual((res.files, res.folders), (14, 8))
        self.assertEqual(snapshot(self.root), before)
        self.assertFalse(os.path.exists(os.path.join(self.root, aes.VAULT_FILE)))
        with open(f"{self.base}/outside.txt", "rb") as f:
            self.assertEqual(f.read(), MARKER + b" outside")

    def test_nothing_readable_on_disk_after_encrypt(self):
        self.build_tree()
        aes.crypter("encrypt", self.root, PASSWORD)
        for dirpath, dirnames, filenames in os.walk(self.root):
            for d in dirnames:
                if not os.path.islink(os.path.join(dirpath, d)):
                    self.assertRegex(d, RANDOM_NAME)
            for f in filenames:
                path = os.path.join(dirpath, f)
                if os.path.islink(path):
                    continue
                if dirpath == self.root and f == aes.VAULT_FILE:
                    continue
                if f != aes.DIR_META:
                    self.assertRegex(f, RANDOM_FILE)
                with open(path, "rb") as fh:
                    data = fh.read()
                self.assertTrue(data.startswith(aes.FILE_MAGIC))
                self.assertNotIn(MARKER, data)
                for word in (b"notes", "фото".encode(), b"onerror", b"backups", b"LLLL", b"DDDD"):
                    self.assertNotIn(word, data)
        leftovers = [f for _, _, fs in os.walk(self.root) for f in fs if f.startswith(aes.TMP_PREFIX)]
        self.assertEqual(leftovers, [])

    def test_wrong_password_changes_nothing(self):
        self.build_tree()
        aes.crypter("encrypt", self.root, PASSWORD)
        encrypted = snapshot(self.root)
        with self.assertRaises(aes.WrongPassword):
            aes.crypter("decrypt", self.root, PASSWORD + "!")
        self.assertEqual(snapshot(self.root), encrypted)

    def test_wrong_password_without_vault_header_changes_nothing(self):
        write(f"{self.root}/a.txt", MARKER)
        write(f"{self.root}/b.txt", MARKER)
        aes.crypter("encrypt", self.root, PASSWORD)
        os.remove(os.path.join(self.root, aes.VAULT_FILE))
        encrypted = snapshot(self.root)
        with self.assertRaises(aes.WrongPassword):
            aes.crypter("decrypt", self.root, "a different password")
        self.assertEqual(snapshot(self.root), encrypted)
        # each .hold file works on its own
        res = aes.crypter("decrypt", self.root, PASSWORD)
        self.assertEqual((res.files, res.errors), (2, []))

    def test_cannot_top_up_with_another_password(self):
        write(f"{self.root}/a.txt", MARKER)
        aes.crypter("encrypt", self.root, PASSWORD)
        write(f"{self.root}/new.txt", MARKER)
        with self.assertRaises(aes.WrongPassword):
            aes.crypter("encrypt", self.root, "another long password")

    def test_incremental_encrypt(self):
        write(f"{self.root}/a.txt", b"one")
        write(f"{self.root}/sub/b.txt", b"two")
        aes.crypter("encrypt", self.root, PASSWORD)
        enc_dir = next(d for d in os.listdir(self.root) if RANDOM_NAME.match(d))
        write(f"{self.root}/c.txt", b"three")
        write(f"{self.root}/{enc_dir}/d.txt", b"four")
        os.makedirs(f"{self.root}/newdir")
        res = aes.crypter("encrypt", self.root, PASSWORD)
        self.assertEqual((res.files, res.folders, res.errors), (2, 1, []))
        res = aes.crypter("decrypt", self.root, PASSWORD)
        self.assertEqual(res.errors, [])
        self.assertEqual(sorted(os.listdir(self.root)), ["a.txt", "c.txt", "newdir", "sub"])
        self.assertEqual(sorted(os.listdir(f"{self.root}/sub")), ["b.txt", "d.txt"])

    def test_restore_never_overwrites(self):
        write(f"{self.root}/a.txt", b"original")
        os.makedirs(f"{self.root}/docs")
        write(f"{self.root}/docs/x", b"in docs")
        aes.crypter("encrypt", self.root, PASSWORD)
        write(f"{self.root}/a.txt", b"added later")
        os.makedirs(f"{self.root}/docs")
        res = aes.crypter("decrypt", self.root, PASSWORD)
        self.assertEqual(res.errors, [])
        with open(f"{self.root}/a.txt", "rb") as f:
            self.assertEqual(f.read(), b"added later")
        with open(f"{self.root}/a (restored 1).txt", "rb") as f:
            self.assertEqual(f.read(), b"original")
        self.assertEqual(os.listdir(f"{self.root}/docs (restored 1)"), ["x"])


class TamperTests(TempDirTest):
    def setUp(self):
        super().setUp()
        for i in range(4):
            write(f"{self.root}/f{i}.txt", MARKER * (i + 1))
        aes.crypter("encrypt", self.root, PASSWORD)
        self.blobs = sorted(f for f in os.listdir(self.root) if f.endswith(".hold"))

    def test_modified_file_is_detected_and_kept(self):
        target = os.path.join(self.root, self.blobs[0])
        with open(target, "r+b") as f:
            f.seek(-20, os.SEEK_END)
            byte = f.read(1)
            f.seek(-20, os.SEEK_END)
            f.write(bytes([byte[0] ^ 1]))
        res = aes.crypter("decrypt", self.root, PASSWORD)
        self.assertEqual(res.files, 3)
        self.assertEqual(len(res.errors), 1)
        self.assertIn("modified", res.errors[0])
        self.assertTrue(os.path.exists(target))
        self.assertTrue(os.path.exists(os.path.join(self.root, aes.VAULT_FILE)))
        self.assertFalse([f for f in os.listdir(self.root) if f.startswith(aes.TMP_PREFIX)])

    def test_modified_header_is_detected(self):
        target = os.path.join(self.root, self.blobs[1])
        with open(target, "r+b") as f:
            f.seek(30)
            byte = f.read(1)
            f.seek(30)
            f.write(bytes([byte[0] ^ 1]))
        res = aes.crypter("decrypt", self.root, PASSWORD)
        self.assertEqual((res.files, len(res.errors)), (3, 1))

    def test_truncated_file_is_detected(self):
        target = os.path.join(self.root, self.blobs[2])
        with open(target, "r+b") as f:
            f.truncate(10)
        res = aes.crypter("decrypt", self.root, PASSWORD)
        self.assertEqual((res.files, len(res.errors)), (3, 1))

    def test_hostile_kdf_parameters_are_refused(self):
        target = os.path.join(self.root, self.blobs[3])
        with open(target, "r+b") as f:
            f.seek(6)
            f.write(bytes([30]))  # would need 128 gib
        res = aes.crypter("decrypt", self.root, PASSWORD)
        self.assertEqual(len(res.errors), 1)
        self.assertIn("unsupported", res.errors[0])

    def test_stored_name_cannot_escape_the_folder(self):
        vault = aes.Vault(aes.Keyring(PASSWORD), aes._read_vault(self.root, aes.Keyring(PASSWORD)).salt)
        evil = os.path.join(self.root, "0" * 20 + ".hold")
        with open(evil, "wb") as out:
            aes.seal_blob(vault, out, b"../escaped.txt", 0o644)
        res = aes.crypter("decrypt", self.root, PASSWORD)
        self.assertTrue(any("invalid" in e for e in res.errors))
        self.assertFalse(os.path.exists(os.path.join(self.base, "escaped.txt")))


class PolicyTests(TempDirTest):
    def test_short_password_refused_for_encryption(self):
        write(f"{self.root}/a.txt", MARKER)
        with self.assertRaises(aes.HoldError):
            aes.crypter("encrypt", self.root, "elevenchars")
        self.assertEqual(os.listdir(self.root), ["a.txt"])

    def test_dangerous_targets_refused(self):
        for target in ("/", os.path.expanduser("~"), os.path.dirname(os.path.abspath(__file__))):
            with self.assertRaises(aes.HoldError):
                aes.validate_target(target)

    def test_original_is_overwritten_before_deletion(self):
        original = MARKER * 1000
        write(f"{self.root}/secret.txt", original)
        held = open(f"{self.root}/secret.txt", "rb")  # keeps old data readable
        try:
            res = aes.crypter("encrypt", self.root, PASSWORD)
            self.assertEqual(res.warnings, [])
            held.seek(0)
            leftover = held.read()
        finally:
            held.close()
        self.assertEqual(len(leftover), len(original))
        self.assertNotIn(MARKER, leftover)

    def test_hard_linked_file_is_not_shredded_and_is_reported(self):
        write(f"{self.root}/shared.txt", MARKER)
        os.link(f"{self.root}/shared.txt", f"{self.base}/other_link.txt")
        res = aes.crypter("encrypt", self.root, PASSWORD)
        self.assertEqual(res.files, 1)
        self.assertTrue(any("hard links" in w for w in res.warnings))
        with open(f"{self.base}/other_link.txt", "rb") as f:
            self.assertEqual(f.read(), MARKER)


class ProgressTests(TempDirTest):
    def test_progress_counts_match_work(self):
        write(f"{self.root}/a.bin", os.urandom(3 << 20))
        write(f"{self.root}/b.txt", MARKER)
        write(f"{self.root}/d1/d2/c.txt", MARKER)
        for mode in ("encrypt", "decrypt"):
            p = aes.Progress()
            aes.crypter(mode, self.root, PASSWORD, p)
            self.assertEqual((p.files_done, p.files_total), (3, 3), mode)
            self.assertEqual((p.folders_done, p.folders_total), (2, 2), mode)
            self.assertEqual(p.bytes_done, p.bytes_total)
            self.assertEqual((p.phase, p.fraction()), ("done", 1.0))


class ParallelTests(TempDirTest):
    def test_worker_count_follows_file_size(self):
        files = lambda size: [("p", "r", size)] * 10
        self.assertEqual(aes._auto_workers(files(8 << 10)), 32)
        self.assertEqual(aes._auto_workers(files(4 << 20)), 8)
        self.assertEqual(aes._auto_workers(files(200 << 20)), 2)
        self.assertEqual(aes._auto_workers([]), 32)

    def test_many_files_round_trip(self):
        for d in range(6):
            for i in range(60):
                write(f"{self.root}/d{d}/sub/f{i}.txt", MARKER + str((d, i)).encode())
        before = snapshot(self.root)
        res = aes.crypter("encrypt", self.root, PASSWORD)
        self.assertEqual((res.files, res.folders, res.errors), (360, 12, []))
        res = aes.crypter("decrypt", self.root, PASSWORD)
        self.assertEqual((res.files, res.folders, res.errors), (360, 12, []))
        self.assertEqual(snapshot(self.root), before)

    def test_same_name_restored_twice_without_loss(self):
        write(f"{self.root}/a.txt", b"first")
        aes.crypter("encrypt", self.root, PASSWORD)
        write(f"{self.root}/a.txt", b"second")
        for i in range(30):
            write(f"{self.root}/x{i}", b"filler")
        aes.crypter("encrypt", self.root, PASSWORD)
        res = aes.crypter("decrypt", self.root, PASSWORD)
        self.assertEqual(res.errors, [])
        got = []
        for n in os.listdir(self.root):
            if n.startswith("a"):
                with open(os.path.join(self.root, n), "rb") as f:
                    got.append(f.read())
        got.sort()
        self.assertEqual(got, [b"first", b"second"])

    def test_one_bad_file_does_not_stop_the_rest(self):
        for i in range(40):
            write(f"{self.root}/f{i}", MARKER)
        os.chmod(f"{self.root}/f7", 0)
        res = aes.crypter("encrypt", self.root, PASSWORD)
        self.assertEqual(res.files, 39)
        self.assertEqual(len(res.errors), 1)
        self.assertIn("f7", res.errors[0])
        os.chmod(f"{self.root}/f7", 0o600)
        res = aes.crypter("decrypt", self.root, PASSWORD)
        self.assertEqual((res.files, res.errors), (39, []))

    def test_fallback_rename_never_overwrites_under_threads(self):
        real_link = os.link
        os.link = lambda *a, **k: (_ for _ in ()).throw(OSError(1, "no hard links"))  # like fat
        try:
            write(f"{self.root}/a.txt", b"first")
            aes.crypter("encrypt", self.root, PASSWORD)
            write(f"{self.root}/a.txt", b"second")
            aes.crypter("encrypt", self.root, PASSWORD)
            res = aes.crypter("decrypt", self.root, PASSWORD)
        finally:
            os.link = real_link
        self.assertEqual(res.errors, [])
        self.assertEqual(sorted(os.listdir(self.root)), ["a (restored 1).txt", "a.txt"])


class WindowsTests(TempDirTest):
    def test_junction_is_not_followed(self):
        # fake a junction: a normal folder that aes treats as one
        outside = os.path.join(self.root, "junction")
        write(f"{outside}/elsewhere.txt", MARKER)
        write(f"{self.root}/a.txt", MARKER)
        real = aes._is_junction
        aes._is_junction = lambda p: os.path.basename(p) == "junction"
        try:
            res = aes.crypter("encrypt", self.root, PASSWORD)
        finally:
            aes._is_junction = real
        self.assertEqual((res.files, res.folders), (1, 0))
        self.assertTrue(any("junction" in x for x in res.skipped))
        with open(f"{outside}/elsewhere.txt", "rb") as f:
            self.assertEqual(f.read(), MARKER)

    def test_drive_and_stream_names_refused(self):
        aes._WINDOWS = True
        try:
            for name in (b"C:evil.txt", b"a.txt:hidden", b"..", b"a/b", b"a\\b"):
                with self.assertRaises(aes.HoldError, msg=name):
                    aes._safe_component(name)
            self.assertEqual(aes._safe_component("ok name.txt".encode()), "ok name.txt")
        finally:
            aes._WINDOWS = os.name == "nt"


class ServerTests(TempDirTest):
    def setUp(self):
        super().setUp()
        import main
        self.main = main
        main._state["directory"] = None
        self.client = main.server.test_client()
        self.headers = {"X-Hold-Token": main.TOKEN}

    def post(self, url, body=None, headers=None, **kw):
        return self.client.post(url, data=json.dumps(body or {}), content_type="application/json",
                                headers=self.headers if headers is None else headers, **kw)

    def run_job(self, body):
        # start a job and wait for its result, like the page does
        r = self.post("/process", body).get_json()
        if r["status"] != "started":
            return r
        for _ in range(600):
            status = self.post("/status").get_json()
            if status["result"]:
                self.assertFalse(status["running"])
                return status["result"]
            time.sleep(0.05)
        self.fail("job did not finish")

    def test_page_carries_token_and_security_headers(self):
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn(self.main.TOKEN, r.get_data(as_text=True))
        csp = r.headers["Content-Security-Policy"]
        self.assertIn("script-src 'self' 'unsafe-eval';", csp)  # no inline or outside scripts
        self.assertIn("default-src 'none'", csp)
        self.assertEqual(r.headers["Cache-Control"], "no-store")
        self.assertNotIn("<script>", r.get_data(as_text=True))

    def test_foreign_host_rejected(self):
        self.assertEqual(self.client.get("/", headers={"Host": "evil.example"}).status_code, 403)
        self.assertEqual(self.post("/process", headers={**self.headers, "Host": "evil.example:80"}).status_code, 403)

    def test_post_without_valid_token_rejected(self):
        for headers in ({}, {"X-Hold-Token": "wrong"}, {"X-Hold-Token": "é" * 10}):
            for url in ("/process", "/upload", "/clear", "/status"):
                self.assertEqual(self.post(url, headers=headers).status_code, 403, (url, headers))

    def test_process_requires_dialog_selection(self):
        write(f"{self.root}/a.txt", MARKER)
        r = self.post("/process", {"mode": "encrypt", "key": PASSWORD, "confirm": PASSWORD, "dir": self.root})
        self.assertEqual(r.get_json()["status"], "error")
        self.assertEqual(os.listdir(self.root), ["a.txt"])

    def test_process_flow(self):
        write(f"{self.root}/a.txt", MARKER)
        self.main._state["directory"] = self.root
        bad = [
            {"mode": "encrypt", "key": PASSWORD, "confirm": PASSWORD + "x"},
            {"mode": "encrypt", "key": "short", "confirm": "short"},
            {"mode": "shred", "key": PASSWORD},
            {"mode": "encrypt", "key": 5},
        ]
        for body in bad:
            self.assertEqual(self.post("/process", body).get_json()["status"], "error", body)
        self.assertEqual(os.listdir(self.root), ["a.txt"])

        r = self.run_job({"mode": "encrypt", "key": PASSWORD, "confirm": PASSWORD})
        self.assertEqual((r["status"], r["files"]), ("success", 1))
        self.assertIsNone(self.main._state["directory"])

        self.main._state["directory"] = self.root
        r = self.run_job({"mode": "decrypt", "key": "nope"})
        self.assertEqual(r["status"], "error")
        self.assertIn("Incorrect password", r["output"])
        r = self.run_job({"mode": "decrypt", "key": PASSWORD})
        self.assertEqual((r["status"], r["files"]), ("success", 1))
        self.assertEqual(os.listdir(self.root), ["a.txt"])

    def test_counts_are_reported_as_numbers(self):  # old ui bug
        for i in range(10):
            write(f"{self.root}/f{i}", MARKER)
        self.main._state["directory"] = self.root
        r = self.run_job({"mode": "encrypt", "key": PASSWORD, "confirm": PASSWORD})
        self.assertEqual(r["files"], 10)

    def test_dropped_folder_is_selected(self):
        write(f"{self.root}/a.txt", MARKER)
        m = self.main
        self.assertEqual(m.select_dropped([self.root]), {"status": "success", "name": "vault"})
        self.assertEqual(m._state["directory"], os.path.realpath(self.root))
        m._state["directory"] = None
        for paths, words in (([], "Drop a folder"), ([self.root, self.base], "one folder"),
                             ([f"{self.root}/a.txt"], "file")):
            r = m.select_dropped(paths)
            self.assertEqual(r["status"], "error")
            self.assertIn(words, r["output"])
        self.assertIsNone(m._state["directory"])
        m._busy.acquire()
        try:
            self.assertIn("Wait", m.select_dropped([self.root])["output"])
        finally:
            m._busy.release()

    def test_drop_event_tells_the_page(self):
        sent = []
        window = type("W", (), {"run_js": lambda self, code: sent.append(code)})()
        event = {"dataTransfer": {"files": [{"name": "vault", "pywebviewFullPath": self.root}]}}
        self.main._on_drop(window, event)
        self.assertEqual(self.main._state["directory"], os.path.realpath(self.root))
        self.assertTrue(sent[0].startswith("window.holdDropped && window.holdDropped({"))
        self.main._on_drop(window, {"dataTransfer": {"files": [{"name": "x"}]}})  # no real path
        self.assertIn('"status": "error"', sent[1])

    def test_progress_reported_and_one_job_at_a_time(self):
        write(f"{self.root}/big.bin", os.urandom(8 << 20))
        write(f"{self.root}/sub/a.txt", MARKER)
        self.main._state["directory"] = self.root
        body = {"mode": "encrypt", "key": PASSWORD, "confirm": PASSWORD}
        self.assertEqual(self.post("/process", body).get_json()["status"], "started")
        second = self.post("/process", body).get_json()
        self.assertEqual(second["status"], "error")
        self.assertIn("already running", second["output"])
        self.assertEqual(self.post("/upload").get_json()["status"], "error")  # no folder change mid job
        seen = []
        while True:
            status = self.post("/status").get_json()
            seen.append(status["progress"]["fraction"])
            if status["result"]:
                break
            time.sleep(0.02)
        self.assertEqual(status["progress"]["files_total"], 2)
        self.assertEqual(status["progress"]["folders_total"], 1)
        self.assertEqual(seen[-1], 1.0)
        self.assertEqual(seen, sorted(seen))  # never goes backwards


if __name__ == "__main__":
    unittest.main(verbosity=2)
