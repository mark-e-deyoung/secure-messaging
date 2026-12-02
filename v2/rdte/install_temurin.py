"""Install the exact reviewed JDK archive on a disposable standard hosted runner.

No secrets or private endpoints. SHA-256 is fixed to the public upstream
release asset digest. Only Linux/Windows x64 are admitted in this fixture.
"""
import hashlib
import os
import pathlib
import platform
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
import zipfile

VERSION = "25.0.5.1+2"
BASE = "https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25.0.5.1%2B2/"
ASSETS = {
    "Linux": ("OpenJDK25U-jdk_x64_linux_hotspot_25.0.5.1_2.tar.gz", "760f91b22c3efc9bd1b64ff950598231be82928cc807e30691a0e7a2995a62c0"),
    "Windows": ("OpenJDK25U-jdk_x64_windows_hotspot_25.0.5.1_2.zip", "849d380ab0a64d9098e7d3a2de28beb73841c3b255c8284f019ccd8748c5eb5b"),
}


def main():
    if platform.machine().lower() not in ("x86_64", "amd64"):
        raise SystemExit("unsupported qualification architecture")
    name, expected = ASSETS[platform.system()]
    temp = pathlib.Path(os.environ["RUNNER_TEMP"]).resolve()
    root = pathlib.Path(tempfile.mkdtemp(prefix="sm-jdk-", dir=temp))
    archive = root / name
    # Fixed upstream asset; no token, no credential forwarding.
    with urllib.request.urlopen(BASE + name, timeout=120) as response, archive.open("wb") as out:
        shutil.copyfileobj(response, out)
    h = hashlib.sha256()
    with archive.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    if h.hexdigest() != expected:
        raise SystemExit("JDK archive digest mismatch")
    unpacked = root / "jdk"
    unpacked.mkdir()
    if name.endswith(".zip"):
        with zipfile.ZipFile(archive) as z:
            for info in z.infolist():
                dest = (unpacked / info.filename).resolve()
                if not dest.is_relative_to(unpacked):
                    raise SystemExit("unsafe ZIP entry")
            z.extractall(unpacked)
    else:
        with tarfile.open(archive, "r:gz") as t:
            t.extractall(unpacked, filter="data")
    children = list(unpacked.iterdir())
    if len(children) != 1 or not children[0].is_dir():
        raise SystemExit("unexpected JDK archive layout")
    home = children[0]
    java = home / "bin" / ("java.exe" if os.name == "nt" else "java")
    version = subprocess.check_output([str(java), "-XshowSettings:properties", "-version"],
                                      stderr=subprocess.STDOUT, text=True, timeout=30)
    # java.runtime.version may include a vendor suffix after the build.
    observed = [l.strip().split("=", 1)[1].strip() for l in version.splitlines()
                if l.strip().startswith("java.runtime.version =")]
    if len(observed) != 1 or not (observed[0] == VERSION or observed[0].startswith(VERSION + "-")):
        raise SystemExit("unexpected JDK runtime version: " + repr(observed))
    with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as f:
        f.write("JAVA_HOME=" + str(home) + "\n")
    with open(os.environ["GITHUB_PATH"], "a", encoding="utf-8") as f:
        f.write(str(home / "bin") + "\n")
    print("verified JDK", observed[0], expected)
    archive.unlink()


if __name__ == "__main__":
    main()
