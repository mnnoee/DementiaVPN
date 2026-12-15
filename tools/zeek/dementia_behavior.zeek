## Behavioral detector for DementiaVPN-like tunnels.
##
## Logs per-connection payload byte entropy (Shannon, via Zeek's built-in
## entropy test), inter-arrival time coefficient of variation (periodicity),
## short flows and one-way flows. Run alongside the base scripts:
##
##   zeek -C -r capture.pcap tools/zeek/dementia_behavior.zeek
##
## The log is written as dementia_behavior.log in the current directory.

module DementiaBehavior;

export {
	redef enum Log::ID += { LOG };

	type Info: record {
		ts: time &log;
		uid: string &log;
		orig_h: addr &log;
		orig_p: port &log;
		resp_h: addr &log;
		resp_p: port &log;
		proto: transport_proto &log;
		duration: interval &log;
		orig_pkts: count &log;
		resp_pkts: count &log;
		orig_bytes: count &log;
		resp_bytes: count &log;
		byte_entropy_orig: double &log;
		byte_entropy_resp: double &log;
		iat_cv: double &log;
		short_flow: bool &log;
		one_way: bool &log;
		periodic: bool &log;
	};
}

# Deliver every payload chunk to the script, not just the first one.
redef udp_content_deliver_all_orig = T;
redef udp_content_deliver_all_resp = T;
redef tcp_content_deliver_all_orig = T;
redef tcp_content_deliver_all_resp = T;

global ent_o: table[conn_id] of opaque of entropy;
global ent_r: table[conn_id] of opaque of entropy;
global last_seen: table[conn_id] of time;
global iat_n: table[conn_id] of count;
global iat_sum: table[conn_id] of double;
global iat_ss: table[conn_id] of double;

function add_content(id: conn_id, is_orig: bool, contents: string)
	{
	if ( is_orig )
		{
		if ( id !in ent_o )
			ent_o[id] = entropy_test_init();
		entropy_test_add(ent_o[id], contents);
		}
	else
		{
		if ( id !in ent_r )
			ent_r[id] = entropy_test_init();
		entropy_test_add(ent_r[id], contents);
		}
	}

event udp_contents(c: connection, is_orig: bool, contents: string)
	{
	add_content(c$id, is_orig, contents);
	}

event tcp_contents(c: connection, is_orig: bool, seq: count, contents: string)
	{
	add_content(c$id, is_orig, contents);
	}

event new_packet(c: connection, p: pkt_hdr)
	{
	local id = c$id;
	local t = network_time();
	if ( id in last_seen )
		{
		local dt = interval_to_double(t - last_seen[id]);
		if ( dt > 0 )
			{
			if ( id !in iat_n )
				{
				iat_n[id] = 0;
				iat_sum[id] = 0.0;
				iat_ss[id] = 0.0;
				}
			iat_n[id] += 1;
			iat_sum[id] += dt;
			iat_ss[id] += dt * dt;
			}
		}
	last_seen[id] = t;
	}

event zeek_init()
	{
	Log::create_stream(DementiaBehavior::LOG,
		[$columns=Info, $path="dementia_behavior"]);
	}

event connection_state_remove(c: connection)
	{
	local id = c$id;
	local eo = 0.0;
	local er = 0.0;
	if ( id in ent_o )
		eo = entropy_test_finish(ent_o[id])$entropy;
	if ( id in ent_r )
		er = entropy_test_finish(ent_r[id])$entropy;

	local n = 0;
	local cv = 0.0;
	if ( id in iat_n && iat_n[id] > 0 )
		{
		local mean = iat_sum[id] / count_to_double(iat_n[id]);
		local var = iat_ss[id] / count_to_double(iat_n[id]) - mean * mean;
		if ( var < 0.0 )
			var = 0.0;
		if ( mean > 0.0 )
			cv = sqrt(var) / mean;
		n = iat_n[id];
		}

	local opkts = c$orig$num_pkts;
	local rpkts = c$resp$num_pkts;
	local obytes = c$orig$size;
	local rbytes = c$resp$size;
	local info: Info = [
		$ts=network_time(),
		$uid=c$uid,
		$orig_h=id$orig_h,
		$orig_p=id$orig_p,
		$resp_h=id$resp_h,
		$resp_p=id$resp_p,
		$proto=get_port_transport_proto(id$orig_p),
		$duration=c$duration,
		$orig_pkts=opkts,
		$resp_pkts=rpkts,
		$orig_bytes=obytes,
		$resp_bytes=rbytes,
		$byte_entropy_orig=eo,
		$byte_entropy_resp=er,
		$iat_cv=cv,
		$short_flow=(opkts + rpkts <= 2),
		$one_way=(obytes == 0 || rbytes == 0),
		$periodic=(n >= 10 && cv > 0.0 && cv < 0.15)
	];
	Log::write(LOG, info);
	delete ent_o[id];
	delete ent_r[id];
	delete last_seen[id];
	delete iat_n[id];
	delete iat_sum[id];
	delete iat_ss[id];
	}
