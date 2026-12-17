# Security policy

Zirh is designed to scan untrusted repositories. Issues where a scanned file or a
template can make Zirh execute code, read/write outside the scan root, hang or crash,
leak a secret value into a report, or hide a finding by injecting into the output are
security vulnerabilities.

**Please report them privately** via GitHub's "Report a vulnerability" (Security tab →
Advisories) instead of opening a public issue. Include a minimal file that reproduces the
problem and the exact command. You will get an answer within 7 days.

False positives / false negatives in rules are *not* security issues — open a normal issue.

## Supported versions

The latest minor release receives security fixes.
