# PCAP Lookup alpha setup

**Maloy Roy Orko | Web Security Insights**

Requirements: PHP 8.2+; no Composer, MySQL or third-party PHP packages.

Run in Kali/Linux from repository root:

    php -S 127.0.0.1:8080 -t public

Open http://127.0.0.1:8080. Upload a classic PCAP file of up to 16 MiB.

Run tests:

    php tests/smoke.php

Windows/XAMPP: configure Apache's document root to the **public/** directory so src/ and tests/ are not web-accessible.

**Current limitations:** classic PCAP only; Ethernet and raw-IP link types; IPv4, basic IPv6 (without extension header traversal), TCP/UDP ports, ICMP and ARP packet counts. This is an alpha, not a complete forensics engine. PCAPNG is M03. Default PHP upload_max_filesize and post_max_size need to be configured to permit desired upload sizes. Keep server bound to localhost during alpha testing.
