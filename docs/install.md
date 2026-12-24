# PCAP Lookup alpha setup

**Maloy Roy Orko | Web Security Insights**

Requirements: 64-bit PHP 8.2+ with standard extensions. No Composer, MySQL, CDN, or third-party runtime package. Python 3 is only needed for the development HTTP integration test.

## Run locally

From the repository root:

    php -d upload_max_filesize=18M -d post_max_size=20M -d memory_limit=128M -S 127.0.0.1:8080 -t public

Open http://127.0.0.1:8080. Upload a classic PCAP file up to 16 MiB. The theme defaults to system preference and can be switched in the top bar. Clear results returns to an empty dashboard.

Windows/XAMPP: configure Apache to serve only the public/ directory. Keep PHP's upload_tmp_dir outside the public document root and restrict its permissions. Do not deploy this alpha publicly without authentication and a deployment review. For Apache/Nginx, configure body/time limits and HTTPS where applicable; cookie Secure is set for direct HTTPS requests.

## Test

    php tests/smoke.php
    python3 tests/http_upload.py

The HTTP suite launches PHP on loopback, creates only synthetic captures, checks upload errors/statuses, verifies headers and confirms temporary files are removed.

## Limits and privacy

- 16 MiB file, 200,000 packets, 256 KiB individual packet record, 10,000 groups each for source IPs, destination IPs, ports and conversations. Files exceeding analysis limits return a clear rejection rather than partial totals.
- The PHP upload path is used for analysis and not moved or stored; temporary files are removed after processing. PHP also removes uploads at request end. Session storage contains only the CSRF token, not capture data. Browser theme preference is the only persistent client setting.
- Classic PCAP only; PCAPNG is M03. Ethernet and raw IP, basic IPv4/IPv6 and transport identification/ports. Unsupported or truncated frames may count without decoded fields; richer protocol support is planned.
- Captures and exports can contain sensitive metadata. Local deployment is intended; the application's offline logic does not make remote hosting equivalent to local processing.
