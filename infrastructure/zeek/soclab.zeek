##! SOC lab Zeek settings. install-zeek.sh copies this file to
##! /opt/zeek/share/zeek/site/soclab.zeek and adds "@load ./soclab" to local.zeek.
##!
##! Zeek is a network analyser: it does not block anything and it does not rely on
##! signatures. It watches an interface and writes one log per protocol (conn, dns,
##! http, ssl, ssh, ...). The settings below make those logs usable by the SIEM.

# Write JSON, which Wazuh can decode without a custom decoder.
@load policy/tuning/json-logs
redef LogAscii::json_timestamps = JSON::TS_ISO8601;

# Add a "community_id" flow hash. Suricata computes the same value, so an analyst can
# pivot from a Suricata alert to the Zeek record of the same connection.
@load policy/protocols/conn/community-id-logging

# Service discovery: one record per server port seen speaking a protocol.
@load policy/protocols/conn/known-services

# Virtual network cards offload checksum calculation, so captured packets often carry
# wrong checksums. Without this, Zeek would silently discard them.
redef ignore_checksums = T;

# Field names. "id.orig_h" would collide with the "data.id" field in the Wazuh index,
# and Suricata already calls these src_ip/dest_ip, so both sources share one schema.
redef Log::default_field_name_map += {
	["id.orig_h"] = "src_ip",
	["id.orig_p"] = "src_port",
	["id.resp_h"] = "dest_ip",
	["id.resp_p"] = "dest_port",
};

# JSON records do not say which log they came from; the SIEM rules need to know.
redef record Conn::Info += { zeek_log: string &log &default="conn"; };
redef record DNS::Info += { zeek_log: string &log &default="dns"; };
redef record HTTP::Info += { zeek_log: string &log &default="http"; };
redef record SSL::Info += { zeek_log: string &log &default="ssl"; };
redef record SSH::Info += { zeek_log: string &log &default="ssh"; };
redef record Weird::Info += { zeek_log: string &log &default="weird"; };
redef record Notice::Info += { zeek_log: string &log &default="notice"; };
redef record Known::ServicesInfo += { zeek_log: string &log &default="known_services"; };
