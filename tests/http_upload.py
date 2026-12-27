"""Local-only M01 integration checks using synthetic, header-only PCAP fixtures."""
import http.cookiejar
import csv
import hashlib
import io
import json
import pathlib
import re
import socket
import struct
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import uuid

ROOT = pathlib.Path(__file__).resolve().parents[1]
LIMIT = 16 * 1024 * 1024

def fixture():
    global_header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    frame = bytes.fromhex("00112233445566778899aabb0800450000280000000040060000c0000201c6336402")
    frame += struct.pack("!HHIIHHHH", 12345, 443, 1, 0, 0x5010, 8192, 0, 0)
    return global_header + struct.pack("<IIII", 1700000000, 123456, len(frame), len(frame)) + frame

def ng_fixture():
    def block(kind, body):
        total = 12 + len(body)
        return struct.pack("<II", kind, total) + body + struct.pack("<I", total)
    frame = fixture()[40:]
    shb = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = block(1, struct.pack("<HHI", 1, 0, 65535))
    epb = block(6, struct.pack("<IIIII", 0, 0, 1234567, len(frame), len(frame)) + frame + b"\0" * (-len(frame) % 4))
    return shb + idb + epb

def m04_fixture():
    ip = fixture()[54:]
    cooked = struct.pack("!HHIHBB8s", 0x8100, 0, 7, 1, 0, 6, b"\0"*8)
    vlan = cooked + struct.pack("!HH", 7, 0x0800) + ip
    frag_ip = bytes.fromhex("4500001c002a200040110000c0000201c6336402") + struct.pack("!HHHH", 12345, 53, 8, 0)
    fragment = struct.pack("!HHIHBB8s", 0x0800, 0, 7, 1, 0, 6, b"\0"*8) + frag_ip
    global_header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 276)
    return global_header + b"".join(struct.pack("<IIII", 1, 0, len(frame), len(frame)) + frame for frame in [vlan, fragment])

def m05_fixture():
    # Synthetic normal TCP ACK, malformed TCP offset, UDP and ICMP headers.
    ip = fixture()[54:]
    malformed = bytearray(ip)
    malformed[20:24] = struct.pack("!HH", 12345, 444)
    malformed[32] = 0
    udp = bytes.fromhex("4500001c002a000040110000c0000201c6336402") + struct.pack("!HHHH", 12345, 53, 8, 0)
    icmp = bytes.fromhex("4500001c002a000040010000c0000201c6336402") + struct.pack("!BBHHH", 8, 0, 0, 1, 2)
    gh = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101)
    return gh + b"".join(struct.pack("<IIII", 1, 0, len(frame), len(frame)) + frame for frame in [ip, malformed, udp, icmp])

def m06_fixture():
    def ipv6(src, dst, sport, dport):
        return (struct.pack("!IHBB", 0x60000000, 8, 17, 64)
                + socket.inet_pton(socket.AF_INET6, src)
                + socket.inet_pton(socket.AF_INET6, dst)
                + struct.pack("!HHHH", sport, dport, 8, 0))
    gh = struct.pack("<IHHIIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 101)
    a = ipv6("2001:db8::1", "2001:db8::2", 100, 200)
    b = ipv6("2001:db8::2", "2001:db8::1", 200, 100)
    return gh + struct.pack("<IIII", 10, 5, len(a), 48) + a + struct.pack("<IIII", 10, 1, len(b), 60) + b

def m07_fixture():
    body = b"GET /synthetic-private-marker HTTP/1.1\r\nHost: example.test\r\n\r\n"
    ip = bytearray(fixture()[54:])
    ip[2:4] = struct.pack("!H", len(ip) + len(body))
    ip[22:24] = struct.pack("!H", 18080)
    frame = bytes(ip) + body
    gh = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101)
    return gh + struct.pack("<IIII", 1, 0, len(frame), len(frame)) + frame

def m08_fixture():
    def block(kind, body):
        size = 12 + len(body)
        return struct.pack("<II", kind, size) + body + struct.pack("<I", size)
    frame = fixture()[40:]
    padded = frame + b"\0" * (-len(frame) % 4)
    shb = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = block(1, struct.pack("<HHI", 1, 0, 65535))
    def epb(tick):
        return block(6, struct.pack("<IIIII", 0, 0, tick, len(frame), len(frame)) + padded)
    spb = block(3, struct.pack("<I", len(frame)) + padded)
    return shb + idb + epb(4000000) + epb(2000000) + spb

def check(condition, message):
    if not condition:
        raise AssertionError(message)

def multipart(fields, filename=None, capture=None, file_field="capture"):
    boundary = uuid.uuid4().hex
    chunks = []
    for key, value in fields:
        chunks.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n{value}\r\n'.encode())
    if filename is not None:
        chunks.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{file_field}"; filename="{filename}"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode())
        chunks.extend([capture, b"\r\n"])
    chunks.append(f"--{boundary}--\r\n".encode())
    return b"".join(chunks), "multipart/form-data; boundary=" + boundary

def run():
    with tempfile.TemporaryDirectory(prefix="pcap-lookup-test-") as tmp:
        tmp = pathlib.Path(tmp)
        uploads = tmp / "uploads"
        sessions = tmp / "sessions"
        uploads.mkdir(mode=0o700)
        sessions.mkdir(mode=0o700)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        url = f"http://127.0.0.1:{port}/"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        log_path = tmp / "server.log"
        with log_path.open("wb") as log:
            server = subprocess.Popen(
                ["php", "-d", "upload_max_filesize=18M", "-d", "post_max_size=20M",
                 "-d", "memory_limit=128M", "-d", "display_errors=0",
                 "-d", f'upload_tmp_dir="{uploads.resolve().as_posix()}"', "-d", f'session.save_path="{sessions.resolve().as_posix()}"',
                 "-S", f"127.0.0.1:{port}", "-t", str(ROOT / "public")],
                cwd=ROOT, stdout=log, stderr=log,
            )
            try:
                def request(path="", body=None, content_type=None, method=None):
                    headers = {"Content-Type": content_type} if content_type else {}
                    req = urllib.request.Request(url + path, data=body, headers=headers, method=method)
                    try:
                        response = opener.open(req, timeout=20)
                    except urllib.error.HTTPError as error:
                        response = error
                    with response:
                        return response.status, response.headers, response.read().decode("utf-8", errors="replace")
                for _ in range(60):
                    try:
                        status, headers, html = request()
                        break
                    except OSError:
                        time.sleep(0.1)
                else:
                    raise AssertionError("Local PHP server did not start")
                check(status == 200 and "No capture analyzed" in html, "GET dashboard")
                check("no-store" in headers.get("Cache-Control", ""), "no-store")
                check("frame-ancestors 'none'" in headers.get("Content-Security-Policy", ""), "CSP")
                cookie = headers.get("Set-Cookie", "")
                check("HttpOnly" in cookie and "SameSite=Strict" in cookie, "session cookie flags")
                csrf = re.search(r'name="csrf" value="([a-f0-9]{64})"', html).group(1)
                print("PASS: dashboard, security headers and session cookie")
                for asset in ("assets/app.css", "assets/theme.js", "assets/analytics.js", "assets/inspector.js", "assets/report.css", "assets/report.js"):
                    check(request(asset)[0] == 200, "Asset unavailable: " + asset)
                print("PASS: local CSS and theme JS assets")
                def upload(expected, label, data=None, fields=None, file_field="capture", filename="synthetic.pcap", marker=None):
                    body, ct = multipart(fields if fields is not None else [("csrf", csrf)], filename, data, file_field)
                    code, response_headers, page = request(body=body, content_type=ct)
                    check(code == expected, f"{label}: HTTP {code}, expected {expected}")
                    check("no-store" in response_headers.get("Cache-Control", ""), f"{label}: cache policy")
                    check(response_headers.get("X-Content-Type-Options") == "nosniff", f"{label}: MIME protection")
                    check(response_headers.get("X-Frame-Options") == "DENY", f"{label}: framing protection")
                    if marker:
                        check(marker in page, f"{label}: missing marker")
                    if expected != 200:
                        check("Capture summary</h2>" not in page, f"{label}: unexpected results")
                    check(not any(uploads.iterdir()), f"{label}: temporary capture retained")
                    print("PASS:", label)
                    return page
                page = upload(200, "valid classic PCAP", fixture(), marker="Capture summary")
                check("192.0.2.1" in page and "198.51.100.2" in page and "TCP" in page, "Decoded metadata not shown")
                page = upload(200, "valid PCAPNG", ng_fixture(), filename="synthetic.pcapng", marker="Capture interfaces")
                check("192.0.2.1" in page and "198.51.100.2" in page and "TCP" in page, "PCAPNG metadata not shown")
                check("1970-01-01 00:00:01.234567000 UTC" in page, "Exact PCAPNG timestamp not shown")
                upload(422, "truncated PCAPNG", ng_fixture()[:-1], filename="synthetic.pcapng")
                upload(422, "wrong PCAPNG trailer", ng_fixture()[:-4] + b"\0"*4, filename="synthetic.pcapng")
                page = upload(200, "SLL2 VLAN and fragment PCAP", m04_fixture(), marker="Header decoding status")
                check("VLAN-tagged packets: 1" in page and "Fragmented packets: 1" in page, "M04 counters absent")
                check("192.0.2.1" in page and "198.51.100.2" in page and "TCP" in page and "UDP" in page, "M04 endpoints absent")
                check("<td>443</td>" in page and "<td>53</td>" not in page, "Fragment port attribution")
                page = upload(200, "observed transport metadata", m05_fixture(), marker="Observed transport statistics")
                check("Transport decoding status" in page and "Observed TCP flags" in page and "ICMP type/code counts" in page, "M05 panels absent")
                check("<td>443</td>" in page and "<td>53</td>" in page and "<td>444</td>" not in page, "Validated port attribution")
                check("<td>ACK</td>" in page and "<td>ICMP 8/0</td>" in page and "<td>malformed</td>" in page, "Transport observations absent")
                page = upload(200, "bidirectional IPv6 conversation", m06_fixture(), marker="IP endpoint statistics")
                check("[2001:db8::1]:100 ⇄ [2001:db8::2]:200" in page, "IPv6 endpoint labels")
                check("Grouped packets: 2" in page and "Unassigned packets: 0" in page, "Conversation reconciliation")
                check("1 / 48 / 48" in page and "1 / 48 / 60" in page and "2 / 96 / 108" in page, "Directional byte counts")
                check("1970-01-01 00:00:10.000000001 UTC" in page and "1970-01-01 00:00:10.000000005 UTC" in page, "Observed time bounds")
                page = upload(200, "application signatures", m07_fixture(), marker="Application signatures (packet-local)")
                check("HTTP/1 Request" in page and "observed_signature" in page, "observed application signature")
                check("synthetic-private-marker" not in page and "example.test" not in page, "application content not displayed")
                page = upload(200, "traffic analytics timeline", m08_fixture(), filename="synthetic.pcapng", marker="Traffic analytics")
                check("Top IP senders" in page and "Top IP receivers" in page and "Destination port distribution" in page, "Analytics panels")
                check("Untimed records: 1 packets / 54 captured bytes / 54 recorded wire bytes" in page, "Untimed chart totals")
                check("1970-01-01 00:00:03 UTC" in page and 'data-packets="0"' in page, "Zero-count interval")
                check('data-packets="3" data-bytes="162" data-wire-bytes="162"' in page, "Distribution totals")
                check('src="assets/analytics.js"' in page and 'id="analytics-metric"' in page, "Local metric control")
                page = upload(200, "packet inspector PCAPNG", m08_fixture(), filename="synthetic.pcapng", marker="Packet inspector")
                check("Matched 3 of 3 records" in page and "Offset 48" in page, "Record evidence")
                check("Section / interface" in page and "0 / 0" in page, "Interface evidence")
                page = upload(200, "packet inspector filtered", fixture(), fields=[("csrf", csrf), ("inspect_protocol", "UDP")], marker="Matched 0 of 1 records")
                check("Capture summary" in page and "No records on this page" in page, "Empty filter results")
                page = upload(200, "packet inspector exact endpoint", fixture(), fields=[("csrf", csrf), ("inspect_ip_a", "198.51.100.2"), ("inspect_port_a", "443")], marker="Matched 1 of 1 records")
                check("Offset 24" in page and "198.51.100.2:443" in page and "data-inspect-preset" in page, "Inspector evidence and drill-down")
                upload(400, "invalid packet filter", fixture(), fields=[("csrf", csrf), ("inspect_page", "4001")])
                upload(400, "non-scalar packet filter", fixture(), fields=[("csrf", csrf), ("inspect_ip_a[]", "192.0.2.1")])
                page = upload(200, "anomaly threshold defaults", fixture(), marker="Explainable traffic indicators")
                check("Insufficient data" in page and "Interpretation limits:" in page and "Supporting evidence" in page, "Anomaly explanations")
                page = upload(200, "anomaly custom thresholds", fixture(), fields=[("csrf", csrf), ("anomaly_minimum_packets", "1"), ("anomaly_protocol_percent", "100"), ("anomaly_port_count", "1"), ("anomaly_captured_bytes", "1")], marker="3 threshold(s) met")
                check("100.00 %" in page and "Dominant protocol concentration" in page and 'value="100"' in page, "Threshold evidence and form state")
                upload(400, "invalid anomaly threshold", fixture(), fields=[("csrf", csrf), ("anomaly_reset_percent", "101")])
                upload(400, "non-scalar anomaly threshold", fixture(), fields=[("csrf", csrf), ("anomaly_minimum_packets[]", "1")])
                capture = m08_fixture()
                digest = hashlib.sha256(capture).hexdigest()
                page = upload(200, "capture SHA-256", capture, filename="synthetic.pcapng", marker=digest)
                for export_format in ("json", "csv", "print"):
                    body, ct = multipart([("csrf", csrf), ("report_format", export_format)], "private-name.pcapng", capture)
                    code, rh, output = request(body=body, content_type=ct)
                    check(code == 200 and digest in output, export_format + " report identity")
                    check("private-name.pcapng" not in output and "no-store" in rh.get("Cache-Control", ""), export_format + " report privacy")
                    check(not any(uploads.iterdir()), export_format + " report cleanup")
                    if export_format == "json":
                        check("application/json" in rh.get("Content-Type", "") and 'filename="pcap-lookup-report.json"' in rh.get("Content-Disposition", ""), "JSON attachment")
                        report = json.loads(output)
                        check(report["totals"] == {"packets": 3, "bytes": 162, "wire_bytes": 162}, "JSON totals")
                        check(report["timeline"]["untimed"]["packets"] == 1 and report["capture"]["sha256"] == digest, "JSON untimed and provenance")
                        check("inspector" not in report and len(report["anomalies"]["rules"]) == 5, "JSON bounded aggregate scope")
                    elif export_format == "csv":
                        check("text/csv" in rh.get("Content-Type", "") and 'filename="pcap-lookup-report.csv"' in rh.get("Content-Disposition", ""), "CSV attachment")
                        rows = {r["path"]:r["value"] for r in csv.DictReader(io.StringIO(output))}
                        check(rows["/totals/packets"] == "3" and rows["/capture/sha256"] == digest and rows["/timeline/untimed/packets"] == "1", "CSV totals and evidence")
                    else:
                        check("text/html" in rh.get("Content-Type", "") and "Print / Save PDF" in output and "Warnings and limitations" in output, "Printable report")
                        check("Packet inspector" not in output and "Untimed records" in output, "Print aggregate scope")
                    print("PASS: report " + export_format)
                upload(400, "invalid report format", fixture(), fields=[("csrf", csrf), ("report_format", "pdf")])
                upload(400, "non-scalar report format", fixture(), fields=[("csrf", csrf), ("report_format[]", "json")])
                upload(403, "report missing CSRF", fixture(), fields=[("report_format", "json")])
                page = upload(200, "SQLite aggregate processing", m08_fixture(), filename="synthetic.pcapng", fields=[("csrf", csrf), ("processing_backend", "sqlite")], marker="sqlite aggregate storage")
                check("3 records" in page and "Capture summary" in page, "SQLite dashboard counts")
                upload(413, "configured capture byte limit", fixture(), fields=[("csrf", csrf), ("processing_file_bytes", "24")])
                upload(422, "configured packet limit", m08_fixture(), filename="synthetic.pcapng", fields=[("csrf", csrf), ("processing_backend", "sqlite"), ("processing_packets", "1")])
                upload(422, "configured group limit", fixture(), fields=[("csrf", csrf), ("processing_backend", "sqlite"), ("processing_groups", "1")])
                upload(400, "invalid processing backend", fixture(), fields=[("csrf", csrf), ("processing_backend", "other")])
                upload(400, "non-scalar processing limit", fixture(), fields=[("csrf", csrf), ("processing_seconds[]", "1")])
                upload(403, "missing CSRF", fixture(), fields=[])
                upload(403, "wrong CSRF", fixture(), fields=[("csrf", "invalid")])
                upload(403, "non-scalar CSRF", fixture(), fields=[("csrf[]", csrf)])
                upload(400, "missing capture", filename=None)
                upload(400, "non-scalar upload", fixture(), file_field="capture[]")
                upload(422, "empty capture", b"")
                upload(415, "invalid signature", b"not a capture".ljust(32, b" "))
                upload(422, "truncated packet", fixture()[:-1])
                upload(422, "invalid header version", fixture()[:4] + b"\x00\x00" + fixture()[6:])
                upload(413, "capture over application limit", b"\x00" * (LIMIT + 1))
                upload(200, "filename ignored", fixture(), filename="untrusted-name.pcap", marker="Capture summary")
                # Independent browser session must not share the first form token.
                separate = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
                with separate.open(url, timeout=20) as response:
                    other_html = response.read().decode("utf-8")
                other_token = re.search(r'name="csrf" value="([a-f0-9]{64})"', other_html).group(1)
                check(other_token != csrf, "Independent session CSRF tokens")
                upload(403, "M13 cross-session token rejected", fixture(), fields=[("csrf", other_token)])
                label = "private&sample.pcap"
                for fmt in ("dashboard", "json", "csv", "print"):
                    page = upload(200, "M13 private filename " + fmt, fixture(), filename=label, fields=[("csrf", csrf), ("report_format", fmt)])
                    check(label not in page and "private&amp;sample.pcap" not in page, "Filename privacy " + fmt)
                for backend in ("memory", "sqlite"):
                    upload(422, "M13 incomplete capture " + backend, fixture()[:-1], fields=[("csrf", csrf), ("processing_backend", backend)])
                    upload(200, "M13 recovery " + backend, fixture(), fields=[("csrf", csrf), ("processing_backend", backend)], marker="Capture summary")
                print("PASS: M13 session isolation, response headers, filename privacy and recovery")
                code, _, page = request()
                check(code == 200 and "No capture analyzed" in page, "Clear results")
                check("192.0.2.1" not in page, "Capture data persisted into another GET")
                check(request(method="PUT")[0] == 405, "Unsupported method")
                check(request("src/Analyzer.php")[0] == 404, "Source outside web root")
                print("PASS: clear results, unsupported method, private source path")
                print("All M01 HTTP acceptance checks passed.")
            finally:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()

if __name__ == "__main__":
    run()
