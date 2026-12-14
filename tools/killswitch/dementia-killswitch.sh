#!/bin/sh
# dementia-killswitch.sh - fail-closed firewall for a Dementia VPN client.
#
# Usage: dementia-killswitch.sh start|stop [server_ip]
#
# While active, everything except loopback, the tunnel interface and the
# Dementia server endpoint is dropped. If the daemon crashes, wg0 disappears
# and user traffic has nowhere to go: no leak into the open interface.
# Apply it to the VPN client only (management access may be cut).
set -eu

TABLE=dementia_ks
ACTION=${1:-}
SERVER_IP=${2:-10.20.2.10}

case "$ACTION" in
start)
	if nft list table inet $TABLE >/dev/null 2>&1; then
		nft delete table inet $TABLE
	fi
	nft add table inet $TABLE
	nft add chain inet $TABLE out '{ type filter hook output priority 0; policy drop; }'
	# Loopback and the tunnel itself.
	nft add rule inet $TABLE out oifname "lo" accept
	nft add rule inet $TABLE out oifname "wg0" accept
	# The encrypted transport (UDP hopping + TCP fallback) to the server.
	nft add rule inet $TABLE out ip daddr $SERVER_IP accept
	# DHCP renew so the client does not lose its lease while protected.
	nft add rule inet $TABLE out udp dport 67 accept
	echo "kill switch ON (server $SERVER_IP)"
	;;
stop)
	nft delete table inet $TABLE 2>/dev/null || true
	echo "kill switch OFF"
	;;
*)
	echo "usage: $0 start|stop [server_ip]" >&2
	exit 2
	;;
esac
