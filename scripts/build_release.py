"""Build an allowlisted, deterministic offline release candidate (Python 3.8+)."""
import argparse
import hashlib
import pathlib
import sys
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from http_upload import fixture, ng_fixture

FILES = (
    "CONTRIBUTING.md",
    "LICENSE",
    "README.md",
    "RELEASE-NOTES.md",
    "SECURITY.md",
    "VERSION",
    "docs/architecture.md",
    "docs/deployment.md",
    "docs/development-status.md",
    "docs/install.md",
    "docs/roadmap.md",
    "docs/security-model.md",
    "public/assets/analytics.js",
    "public/assets/app.css",
    "public/assets/inspector.js",
    "public/assets/report.css",
    "public/assets/report.js",
    "public/assets/theme.js",
    "public/index.php",
    "scripts/build_release.py",
    "src/Analysis/AggregateStore.php",
    "src/Analysis/AnomalyRules.php",
    "src/Analysis/AnomalyThresholds.php",
    "src/Analysis/ConversationAggregator.php",
    "src/Analysis/InspectorQuery.php",
    "src/Analysis/PacketInspector.php",
    "src/Analysis/ProcessingBudget.php",
    "src/Analysis/ProcessingOptions.php",
    "src/Analysis/TrafficAnalytics.php",
    "src/Analyzer.php",
    "src/Capture/PcapReader.php",
    "src/Capture/PcapngReader.php",
    "src/Decode/ApplicationClassifier.php",
    "src/Decode/LinkDecoder.php",
    "src/Decode/NetworkDecoder.php",
    "src/Decode/TransportDecoder.php",
    "src/Http/UploadController.php",
    "src/Report/ReportBuilder.php",
    "src/Report/ReportWriter.php",
    "src/View/AnomalyView.php",
    "src/View/InspectorView.php",
    "src/View/ProcessingView.php",
    "src/View/ReportView.php",
    "src/View/TrafficDashboard.php",
    "tests/analytics_ui.js",
    "tests/anomaly_rules.php",
    "tests/application_classifier.php",
    "tests/conversation_engine.php",
    "tests/http_upload.py",
    "tests/inspector_ui.js",
    "tests/large_capture_benchmark.php",
    "tests/link_network_decoder.php",
    "tests/packet_inspector.php",
    "tests/pcap_reader.php",
    "tests/pcapng_reader.php",
    "tests/processing_limits.php",
    "tests/release_acceptance.py",
    "tests/report_exports.php",
    "tests/security_regression.php",
    "tests/smoke.php",
    "tests/traffic_analytics.php",
    "tests/transport_decoder.php",
)

def digest(data):
    return hashlib.sha256(data).hexdigest()

def contents():
    version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    if version != "1.0.0-rc.1":
        raise ValueError("This builder is for the reviewed RC version only.")
    files = {}
    for name in FILES:
        path = ROOT / name
        if path.resolve() != path or not path.is_file():
            raise ValueError("Missing or non-regular package input: " + name)
        # Normalize the allowlisted text files for consistent Windows/Linux builds.
        files[name] = path.read_bytes().replace(b"\r\n", b"\n")
    samples = {"examples/demo.pcap": fixture(), "examples/demo.pcapng": ng_fixture()}
    files.update(samples)
    files["examples/README.md"] = (
        "# Synthetic examples\n\n"
        "Generated header-only captures; no real traffic or application payloads.\n"
        "Both files have one TCP packet, 54 captured/wire bytes, "
        "192.0.2.1 to 198.51.100.2, destination port 443.\n"
        "Classic timestamp: 1700000000.123456 UTC epoch seconds; "
        "PCAPNG timestamp: 1.234567 UTC epoch seconds.\n\n"
        "Sample SHA-256:\n\n"
        + "".join("- " + name + ": " + digest(data) + "\n" for name, data in samples.items())
    ).encode("utf-8")
    return version, files

def build(output):
    version, files = contents()
    output.mkdir(parents=True, exist_ok=True)
    prefix = "PCAP-Lookup-v" + version
    archive = output / (prefix + ".zip")
    # Fixed order, timestamp, Unix permissions and no compressor-dependent metadata.
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_STORED) as z:
        for name, data in sorted(files.items()):
            info = zipfile.ZipInfo(prefix + "/" + name, (2026, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            z.writestr(info, data)
    checksum = output / "SHA256SUMS.txt"
    checksum.write_bytes((digest(archive.read_bytes()) + "  " + archive.name + "\n").encode("ascii"))
    return archive, checksum

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=pathlib.Path, default=ROOT / "dist")
    args = parser.parse_args()
    archive, checksum = build(args.output.resolve())
    print(archive)
    print(checksum.read_text(encoding="ascii").strip())
