"""Read and verify the UI assets that the Rust client embeds in packages."""

import hashlib
from pathlib import Path


UI_DIR = Path(__file__).resolve().parents[1] / "clients/wobbegong-secure/ui"
UI_DIGEST_ENV = "WBG_PACKAGED_UI_SHA256"
SOURCE_COMMIT_ENV = "WBG_BUILD_SOURCE_COMMIT"
# Keep this list aligned with the assets served by wbg-daemon's UI gateway.
UI_FILES = (
    "index.html", "styles.css", "theme.js", "app.js", "video-session.js", "youtube-player.html", "youtube-player.js",
    "gif-coffee.gif", "gif-doggie.gif", "gif-sprinting.gif",
)


def read_ui_assets():
    return {name: (UI_DIR / name).read_bytes() for name in UI_FILES}


def ui_digest(assets):
    digest = hashlib.sha256()
    for name, data in assets.items():
        digest.update(name.encode("ascii") + b"\0")
        digest.update(hashlib.sha256(data).digest())
    return digest.hexdigest()


def verify_embedded_ui(binary_name, binary, assets):
    for name, data in assets.items():
        if not data or data not in binary:
            raise SystemExit(f"{binary_name} is missing current embedded UI asset {name}")


def verify_embedded_source_commit(binary_name, binary, source_commit):
    if source_commit.encode("ascii") not in binary:
        raise SystemExit(f"{binary_name} is missing the source commit for this build")
