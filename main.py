import hmac
import json
import os
import secrets
import sys
import threading
import webbrowser

import webview
from flask import Flask, abort, jsonify, render_template, request

import lib.aes as aes

# pyinstaller unpacks data files into _MEIPASS
BASE_DIR = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
GUI_DIR = os.path.join(BASE_DIR, "gui")
ASSET_DIR = os.path.join(GUI_DIR, "assets")

server = Flask(__name__, static_folder=ASSET_DIR, static_url_path="/assets", template_folder=GUI_DIR)
server.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0
server.config["MAX_CONTENT_LENGTH"] = 64 * 1024

# new token every launch, required on every post
TOKEN = secrets.token_urlsafe(32)
# blocks dns rebinding
ALLOWED_HOSTS = {"127.0.0.1", "localhost", "[::1]"}
# unsafe-eval is needed by pywebview's dom events (drag and drop), inline and outside scripts stay blocked
CSP = ("default-src 'none'; script-src 'self' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; "
       "img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; "
       "frame-ancestors 'none'")

_state = {"directory": None}  # only set by the native dialog
_busy = threading.Lock()
_job = {"progress": None, "result": None}


def _hostname(host):
    colon = host.rfind(":")
    return host[:colon] if colon > host.rfind("]") else host


@server.before_request
def guard():
    if _hostname(request.host) not in ALLOWED_HOSTS:
        abort(403)
    if request.method not in ("GET", "HEAD"):
        supplied = request.headers.get("X-Hold-Token", "").encode("utf-8", "replace")
        if not hmac.compare_digest(supplied, TOKEN.encode()):
            abort(403)


@server.after_request
def add_headers(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def _sentence(message):
    message = message[:1].upper() + message[1:]
    return message if message.endswith(".") else message + "."


def _error(message):
    return jsonify({"status": "error", "output": _sentence(message)})


@server.route("/")
def landing():
    return render_template("index.html", token=TOKEN)


def choose_directory():
    dialog = webview.FileDialog.FOLDER if hasattr(webview, "FileDialog") else webview.FOLDER_DIALOG
    picked = webview.windows[0].create_file_dialog(dialog)
    return picked[0] if picked else None


@server.route("/upload", methods=["POST"])
def select():
    if _busy.locked():
        return _error("wait for the current job to finish")
    directory = choose_directory()
    if not directory:
        return jsonify({"status": "cancel"})
    directory = os.path.realpath(directory)
    _state["directory"] = directory
    return jsonify({"status": "success", "name": os.path.basename(directory) or directory})


def select_dropped(paths):
    # paths come from the os drop event, the page can't fake them
    if _busy.locked():
        return {"status": "error", "output": "Wait for the current job to finish."}
    if not paths:
        return {"status": "error", "output": "Drop a folder from your computer."}
    if len(paths) > 1:
        return {"status": "error", "output": "Drop one folder at a time."}
    directory = os.path.realpath(paths[0])
    if not os.path.isdir(directory):
        return {"status": "error", "output": "That's a file. Drop a folder instead."}
    _state["directory"] = directory
    return {"status": "success", "name": os.path.basename(directory) or directory}


def _on_drop(window, event):
    files = (event.get("dataTransfer") or {}).get("files") or []
    paths = [f["pywebviewFullPath"] for f in files if f.get("pywebviewFullPath")]
    result = select_dropped(paths)
    window.run_js(f"window.holdDropped && window.holdDropped({json.dumps(result)})")


def _listen_for_drops(window):
    from webview.dom import DOMEventHandler
    window.dom.body.on("drop", DOMEventHandler(lambda e: _on_drop(window, e), True, True))


DEV_URL = "https://xaocaf.github.io"  # fixed, the page can't choose what opens


@server.route("/dev", methods=["POST"])
def dev():
    webbrowser.open(DEV_URL)
    return jsonify({"status": "success"})


@server.route("/clear", methods=["POST"])
def clear():
    if _busy.locked():
        return _error("wait for the current job to finish")
    _state["directory"] = None
    return jsonify({"status": "success"})


@server.route("/process", methods=["POST"])
def process():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return _error("invalid request.")
    mode, password, confirm = data.get("mode"), data.get("key"), data.get("confirm")
    if mode not in ("encrypt", "decrypt") or not isinstance(password, str):
        return _error("invalid request.")

    directory = _state["directory"]
    if not directory:
        return _error("please select a directory first.")
    if not os.path.isdir(directory):
        return _error("directory not found.")
    if not any(files for _, _, files in os.walk(directory)):
        return _error("directory is empty.")
    try:
        aes.validate_target(directory)
        if mode == "encrypt":
            aes.validate_password(password)
        elif not password:
            raise aes.HoldError("enter the password")
    except aes.HoldError as e:
        return _error(str(e))
    if mode == "encrypt":
        if not isinstance(confirm, str) or not hmac.compare_digest(password.encode(), confirm.encode()):
            return _error("passwords do not match")

    if not _busy.acquire(blocking=False):
        return _error("another job is already running")
    progress = aes.Progress()
    _job.update(progress=progress, result=None)
    threading.Thread(target=_run, args=(mode, directory, password, progress), daemon=True).start()
    return jsonify({"status": "started"})


def _run(mode, directory, password, progress):
    try:
        result = aes.crypter(mode, directory, password, progress)
        _job["result"] = _summary(mode, result)
    except aes.HoldError as e:
        _job["result"] = {"status": "error", "output": _sentence(str(e))}
    except Exception:
        _job["result"] = {"status": "error", "output": "Something went wrong. Nothing more was changed."}
    finally:
        progress.phase = "done"
        _busy.release()


def _count(n, word):
    return f"{n} {word}" + ("" if n == 1 else "s")


def _summary(mode, result):
    done = result.files + result.folders
    if result.errors:
        status = "partial" if done else "error"
    else:
        status = "success" if done else "empty"
    verb = mode.capitalize() + "ed"
    if status == "empty":
        what = "unencrypted" if mode == "encrypt" else "encrypted"
        message = f"Nothing to {mode}: no {what} files found."
    else:
        message = f"{verb} {_count(result.files, 'file')} and {_count(result.folders, 'folder')}."
        if result.errors:
            message += f" {len(result.errors)} failed."
    if status == "success":
        _state["directory"] = None
    return {
        "status": status,
        "output": message,
        "files": result.files,
        "folders": result.folders,
        "errors": result.errors[:20],
        "warnings": result.warnings[:20],
        "skipped": result.skipped[:20],
    }


@server.route("/status", methods=["POST"])
def status():
    progress = _job["progress"]
    if progress is None:
        return jsonify({"running": False, "progress": None, "result": None})
    running = _busy.locked() and _job["result"] is None
    return jsonify({"running": running, "progress": progress.snapshot(), "result": _job["result"]})


def main():
    window = webview.create_window("hold | gui", server, resizable=False)
    window.events.loaded += lambda: _listen_for_drops(window)
    if sys.platform.startswith("linux"):
        webview.start(gui="qt")
    else:
        webview.start()


if __name__ == "__main__":
    main()
