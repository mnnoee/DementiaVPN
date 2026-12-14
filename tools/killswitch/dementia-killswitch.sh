#!/bin/sh
# dementia-killswitch.sh - fail-closed firewall for a Dementia VPN client.
#
# Usage: dementia-killswitch.sh start|stop [server_ip ...]
#
# While active, everything except loopback, the tunnel interface and the
# Dementia server endpoints (UDP and TCP may live on different IPs with
# multi-IP) is dropped. If the daemon crashes, wg0 disappears and user
# traffic has nowhere to go: no leak into the open interface.
# Apply it to the VPN client only (management access may be cut).
set -eu

TABLE=dementia_ks
ACTION=${1:-}
shift 2>/dev/null || true
SERVER_IPS=${*:-10.20.2.10}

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
	# The encrypted transport (UDP hopping + TCP fallback) to the servers.
	for ip in $SERVER_IPS; do
		nft add rule inet $TABLE out ip daddr "$ip" accept
	done
	# DHCP renew so the client does not lose its lease while protected.
	nft add rule inet $TABLE out udp dport 67 accept
	echo "kill switch ON (servers $SERVER_IPS)"
	;;
stop)
	nft delete table inet $TABLE 2>/dev/null || true
	echo "kill switch OFF"
	;;
*)
	echo "usage: $0 start|stop [server_ip ...]" >&2
	exit 2
	;;
esac
