"""Build twice, verify the package, then test a fresh extracted installation."""
import pathlib
import subprocess
import sys
import tempfile
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from build_release import build, contents, digest

def require(condition, message):
    if not condition:
        raise AssertionError(message)

def run():
    with tempfile.TemporaryDirectory(prefix="pcap-release-") as temp:
        temp = pathlib.Path(temp)
        first, checksum = build(temp / "first")
        second, _ = build(temp / "second")
        raw = first.read_bytes()
        require(raw == second.read_bytes(), "Package is not reproducible")
        require(checksum.read_text(encoding="ascii").strip() == digest(raw) + "  " + first.name,
                "Archive checksum mismatch")
        version, files = contents()
        prefix = "PCAP-Lookup-v" + version
        extracted = temp / "fresh"
        with zipfile.ZipFile(first) as z:
            expected = [prefix + "/" + name for name in sorted(files)]
            require(z.namelist() == expected, "Unexpected archive entries")
            require(z.testzip() is None, "Archive integrity failed")
            for name, data in files.items():
                require(z.read(prefix + "/" + name) == data, "Package file mismatch: " + name)
            # This archive was generated locally and every member matched the allowlist.
            z.extractall(extracted)
        fresh = extracted / prefix
        require((fresh / "LICENSE").read_bytes() == files["LICENSE"],
                "MIT license not preserved")
        require(files["LICENSE"].startswith(b"MIT License\n") and
                b"Copyright (c) 2026 Maloy Roy Orko | Web Security Insights" in files["LICENSE"],
                "Expected MIT license and copyright notice")
        require((fresh / "SECURITY.md").read_bytes() == files["SECURITY.md"],
                "Security policy not preserved")
        print("M00 foundation: MIT license and security policy preserved in candidate.")
        require(not (fresh / ".git").exists() and not (fresh / ".env").exists(),
                "Private repository state in package")
        require((fresh / "examples/demo.pcap").read_bytes() == files["examples/demo.pcap"],
                "Classic demo not installed")
        require((fresh / "examples/demo.pcapng").read_bytes() == files["examples/demo.pcapng"],
                "PCAPNG demo not installed")
        # The same fixture bytes are uploaded by the existing full local HTTP suite.
        # Running from the extracted package requires no source checkout or Composer.
        private = temp / "private aggregate storage"
        private.mkdir(mode=0o700)
        subprocess.run(["php", "-d", "memory_limit=128M", "-d",
                        f'upload_tmp_dir="{private.resolve().as_posix()}"',
                        str(fresh / "tests/processing_limits.php")],
                       cwd=fresh, check=True, timeout=120)
        subprocess.run([sys.executable, str(fresh / "tests/http_upload.py")],
                       cwd=fresh, check=True, timeout=180)
        print("M14 package acceptance passed: deterministic ZIP, SHA-256, "
              + str(len(files)) + " allowlisted files, clean extraction and local HTTP suite.")
        print("M14 candidate SHA-256: " + digest(raw))

if __name__ == "__main__":
    run()
