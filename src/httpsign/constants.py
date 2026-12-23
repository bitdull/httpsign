import re

DEFAULT_SIGNATURE_LABEL = "sig1"

# RFC 8941, Section 3.1.2: Structured Field keys must begin
# with a lowercase ASCII letter or an asterisk.
LABEL_PATTERN = re.compile(r"[a-z*][a-z0-9_.*-]*")
