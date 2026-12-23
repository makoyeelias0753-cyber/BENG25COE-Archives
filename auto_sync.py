import os
import time
import requests
from pathlib import Path
from urllib.parse import quote

# =========================================================
# CONFIGURATION
# =========================================================
# Badilisha kuwa URL yako ya mtandaoni ukishaweka online (mf. https://beng25coe.up.railway.app)
SERVER_URL = os.environ.get("ARCHIVE_URL", "http://127.0.0.1:5000")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")

# Folder maalum la kupokelea downloads za WhatsApp / Chrome
WATCH_DIR = Path(os.environ.get("WATCH_DIR", Path.home() / "Downloads" / "BENG25COE_Inbox"))
WATCH_DIR.mkdir(parents=True, exist_ok=True)

TEMP_EXTENSIONS = {".crdownload", ".part", ".tmp", ".opdownload"}


def is_file_ready(path: Path) -> bool:
    if path.name.startswith(".") or path.suffix.lower() in TEMP_EXTENSIONS:
        return False
    try:
        size1 = path.stat().st_size
        if size1 == 0:
            return False
        time.sleep(1.2)
        size2 = path.stat().st_size
        if size1 != size2:
            return False
        with open(path, "rb"):
            return True
    except OSError:
        return False


def upload_and_remove(path: Path):
    print(f"📤 Uploading: {path.name} ({path.stat().st_size / (1024*1024):.2f} MB)...")
    headers = {
        "X-Admin-Password": ADMIN_PASSWORD,
        "X-Filename": quote(path.name),
        "X-Semester": "INBOX",
        "X-Category": "notes",
        "X-Module": "WhatsApp Inbox",
        "X-Visibility": "private",
    }

    try:
        with open(path, "rb") as f:
            res = requests.post(
                f"{SERVER_URL.rstrip('/')}/api/auto-upload",
                data=f,
                headers=headers,
                timeout=600,
            )
        if res.status_code == 201:
            path.unlink()  # Delete from PC immediately after upload!
            print(f"✅ Uploaded & deleted from PC: {path.name}")
        else:
            print(f"⚠️ Server rejected ({res.status_code}): {res.text}")
    except Exception as e:
        print(f"❌ Upload failed (file kept safely on PC): {e}")


def main():
    print("==============================================")
    print("🚀 BENG25COE WhatsApp Auto-Sync Running!")
    print(f"📂 Watching Folder: {WATCH_DIR}")
    print(f"☁️ Target Server:   {SERVER_URL}")
    print("==============================================")

    while True:
        try:
            for item in WATCH_DIR.iterdir():
                if item.is_file() and is_file_ready(item):
                    upload_and_remove(item)
        except Exception as e:
            print(f"Watcher error: {e}")
        time.sleep(2)


if __name__ == "__main__":
    main()