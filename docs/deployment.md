# Local deployment — PCAP Lookup v1.0.0-rc.1

**Maloy Roy Orko | Web Security Insights**

This is a release candidate intended for local, single-user offline analysis.
No credentials, Composer, database server, external API or live capture driver is required.
Do not expose the PHP development server or this candidate to other hosts.
The application has CSRF controls, not a multi-user authentication system.

## Prerequisites

- 64-bit PHP 8.2, 8.3 or 8.4; standard PHP extensions.
- PDO SQLite is optional for analysis, required to run the full regression suite.
- Python 3 and Node.js are development/test tools only.
- Store captures, reports and PHP temporary/session directories outside the web root.

## Kali / Debian-based Linux

Install or use a supported PHP version. On systems with the appropriate PHP packages:

    sudo apt update
    sudo apt install php-cli php-sqlite3
    php -v
    php -r 'echo PHP_INT_SIZE === 8 ? "64-bit\n" : "Unsupported\n";'
    php -m

Extract the candidate ZIP into a private directory or use the reviewed source checkout.
From its root:

    php -d upload_max_filesize=18M -d post_max_size=20M -d memory_limit=128M -S 127.0.0.1:8080 -t public

Open http://127.0.0.1:8080. Stop with Ctrl+C. Use a different unused local port if necessary.
A package manager may offer PHP newer than the tested matrix; verify compatibility before use.

## Windows / XAMPP PHP

Install a XAMPP distribution with a supported 64-bit PHP version. Extract the
candidate to a directory outside htdocs, e.g. C:\PCAP-Lookup-v1.0.0-rc.1.
The safest simple local setup is to use XAMPP's bundled PHP CLI, not its Apache server.

PowerShell:

    cd C:\PCAP-Lookup-v1.0.0-rc.1
    & C:\xampp\php\php.exe -v
    & C:\xampp\php\php.exe -m
    & C:\xampp\php\php.exe -d upload_max_filesize=18M -d post_max_size=20M -d memory_limit=128M -S 127.0.0.1:8080 -t public

Adjust the PHP path to your actual XAMPP installation. If PDO SQLite is unavailable,
select the memory backend; optionally enable the installed pdo_sqlite extension
in the PHP configuration shown by php --ini. On Windows, use a private temporary directory with appropriate Windows filesystem ACLs; POSIX mode bits alone do not enforce Windows access restrictions. Restart the PHP process after edits.
Open http://127.0.0.1:8080 and stop the process with Ctrl+C.

For an advanced local Apache configuration, the document root must be the
package's public directory only; restrict directory access to local clients
and keep all temporary/session directories private. Do not copy the entire
repository into htdocs. Apache/XAMPP configuration is not covered by the CLI CI test.

## Verify candidate archive

From the download directory on Linux:

    sha256sum -c SHA256SUMS.txt

On PowerShell:

    Get-FileHash .\PCAP-Lookup-v1.0.0-rc.1.zip -Algorithm SHA256
    Get-Content .\SHA256SUMS.txt

Compare the entire SHA-256 value to the accompanying checksum. A checksum detects
corruption; it is not a signed statement of publisher identity. Extract only
the candidate obtained from the intended repository or verified CI run.

## First analysis

1. Upload examples/demo.pcap from the extracted package.
2. Confirm one TCP record, 54 captured bytes, 54 wire bytes, source 192.0.2.1,
   destination 198.51.100.2 and port 443.
3. Repeat with examples/demo.pcapng; totals are identical, timestamps differ.
4. Export JSON/CSV or open the print report by re-selecting the same capture.
5. Clear results. Do not upload sensitive captures unless explicitly authorized;
   exported metadata remains sensitive even if no payload is included.

The samples are generated from synthetic header-only fixtures. Their SHA-256
values are recorded in examples/README.md. No real capture is included.

## Build and verification

From the source checkout (or extracted candidate), with Python 3 installed:

    python3 scripts/build_release.py
    python3 tests/release_acceptance.py

On Windows, use python instead if that is the installed executable. Ensure
php is on PATH for the acceptance test. The build writes the candidate ZIP
and SHA256SUMS.txt under dist. The acceptance script builds twice, validates the
checksum and exact file list, extracts to a fresh temporary directory, and
runs the entire loopback HTTP suite from the extracted package. No public
deployment or live network capture is performed.

## Before a stable release

- Maintainer explicitly selects and adds the license (no license presently selected).
- Review and approve draft PR #16, complete M00 foundation checks, and merge into main.
- Verify CI on the intended release commit, review the platform guides and manually
  test the browser and XAMPP/Apache configuration if advertised.
- Review real-world authorized capture accuracy and operational constraints.
- Only then select the final release version, rebuild and verify the checksums,
  and authorize the release/tag. No automatic stable release is configured.

See [detailed setup and limits](install.md), [security model](security-model.md)
and [development status](development-status.md).
