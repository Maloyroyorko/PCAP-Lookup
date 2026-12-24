# Security Model

**Credit:** Maloy Roy Orko - Web Security Insights

All capture files and their contents are **untrusted input**. The tool is passive and offline-first.

- Validate upload errors, size, magic bytes and file structure; never trust extensions.
- Store captures outside the public web root with randomized names and restrictive permissions.
- Bounds-check binary reads, block lengths, offsets and timestamps; handle malformed packets without fatal errors.
- Cap resource use (CPU, memory, input size, packets, disk, processing time) and implement cleanup.
- Escape all HTML derived from packets and protect exports from CSV formula injection.
- Use CSRF protection for state-changing operations, secure sessions and defensive headers.
- Avoid logging payload contents, secrets or private metadata unnecessarily.
- Use authentication if publicly deployed; no automatic external lookups.
- Findings are observations with packet evidence, not conclusive attribution.
- Keep real or sensitive capture files out of public Git history.
