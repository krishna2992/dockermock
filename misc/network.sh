#!/bin/sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"

DEFAULT_INTERFACE="$(route -n get default 2>/dev/null | awk '/interface:/{print $2}')"
echo "Using default interface $DEFAULT_INTERFACE"

cat > "$SCRIPT_DIR/nat.conf" <<EOF
ext_if="$DEFAULT_INTERFACE"

table <cni-nat>

# NAT (optional; comment out for testing inbound SSH)
nat on \$ext_if inet from !(\$ext_if) -> (\$ext_if)

nat-anchor "cni-rdr/*"
rdr-anchor "cni-rdr/*"

EOF

echo "$SCRIPT_DIR/nat.conf"
