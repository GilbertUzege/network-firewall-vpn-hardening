#!/usr/bin/env python3
"""Redact secrets from a pfSense config.xml so it can be published in a portfolio repo.

Usage:
    python3 sanitize_config.py config-pfsense.home.arpa-20261201.xml pfsense/config-sanitized.xml

Export the UNENCRYPTED backup for this (Diagnostics > Backup & Restore > uncheck "Encrypt"),
sanitise it, then delete the raw export. Always review the output before committing:
    grep -inE 'key|secret|pass|hash|psk|prv' pfsense/config-sanitized.xml
"""
import sys
import xml.etree.ElementTree as ET

# Element names whose text is secret anywhere in the tree.
SECRET_TAGS = {
    "bcrypt-hash", "sha512-hash", "md5-hash", "nt-hash", "password", "passwd",
    "prv",                      # certificate / CA private keys
    "privatekey",               # WireGuard tunnel private key
    "presharedkey",             # WireGuard peer PSK
    "pre-shared-key", "psk",    # IPsec
    "secret", "secret2", "radius_secret", "radius_secret2",
    "varusersmotpinitsecret",   # FreeRADIUS: TOTP / mOTP seed  <- MFA seed, critical
    "varuserspin",              # FreeRADIUS: PIN
    "varuserspassword",         # FreeRADIUS: user password
    "apikey", "api_key", "ldap_bindpw", "bindpw", "shared_key", "tls",
    "varusersmotppin",          # FreeRADIUS: OTP PIN
    "varclientsharedsecret",    # FreeRADIUS: NAS client shared secret
    "authorizedkeys",           # SSH public keys (not secret, but personal)
    "rocommunity", "rwcommunity", "encryption_password",
}
# Safety net: any element whose name contains one of these is treated as secret too.
SECRET_SUBSTRINGS = ("secret", "password", "passwd", "privatekey", "presharedkey", "psk")
# Elements whose text identifies you or your hardware rather than the lab.
PERSONAL_TAGS = {"email", "hwid", "uniqid_hash"}


def sanitize(path_in, path_out):
    raw = open(path_in, "rb").read()
    if b"BEGIN config.xml" in raw:
        sys.exit("This is an ENCRYPTED backup. Export again with 'Encrypt this configuration file' unchecked.")
    tree = ET.ElementTree(ET.fromstring(raw))
    redacted = {}
    for el in tree.iter():
        tag = el.tag.lower()
        is_secret = tag in SECRET_TAGS or any(sub in tag for sub in SECRET_SUBSTRINGS)
        if (is_secret or tag in PERSONAL_TAGS) and (el.text or "").strip():
            el.text = "REDACTED"
            redacted[tag] = redacted.get(tag, 0) + 1
    # Certificates (crt) are public, but they're long base64 noise in a portfolio; shorten them.
    for el in tree.iter("crt"):
        if el.text and len(el.text) > 40:
            el.text = "BASE64-CERTIFICATE-OMITTED"
            redacted["crt (omitted)"] = redacted.get("crt (omitted)", 0) + 1
    ET.indent(tree, space="\t")
    tree.write(path_out, encoding="utf-8", xml_declaration=True)
    return redacted


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    counts = sanitize(sys.argv[1], sys.argv[2])
    print(f"Wrote {sys.argv[2]}")
    for tag, n in sorted(counts.items()):
        print(f"  redacted {n:3d} x <{tag}>")
    print("Review it before committing:  grep -inE 'key|secret|pass|hash|psk|prv' " + sys.argv[2])
