namespace ServiceLib.Models.CoreConfigs;

public class SingboxConfig
{
    public Log4Sbox log { get; set; }
    public Dns4Sbox? dns { get; set; }
    public List<Inbound4Sbox> inbounds { get; set; }
    public List<Outbound4Sbox> outbounds { get; set; }
    public List<Endpoints4Sbox>? endpoints { get; set; }
    public Route4Sbox route { get; set; }
    public List<HttpClient4Sbox>? http_clients { get; set; }
    public Experimental4Sbox? experimental { get; set; }
}

public class Log4Sbox
{
    public bool? disabled { get; set; }
    public string level { get; set; }
    public string output { get; set; }
    public bool? timestamp { get; set; }
}

public class Dns4Sbox
{
    public List<Server4Sbox> servers { get; set; }
    public List<Rule4Sbox> rules { get; set; }
    public string? final { get; set; }
    public bool? optimistic { get; set; }
    public string? strategy { get; set; }
    public bool? disable_cache { get; set; }
    public bool? disable_expire { get; set; }
    public bool? independent_cache { get; set; }
    public int? cache_capacity { get; set; }
    public bool? reverse_mapping { get; set; }
    public string? client_subnet { get; set; }
}

public class Route4Sbox
{
    public Rule4Sbox? default_domain_resolver { get; set; } // or string
    public bool? auto_detect_interface { get; set; }
    public List<Rule4Sbox> rules { get; set; }
    public List<Ruleset4Sbox>? rule_set { get; set; }
    public string? final { get; set; }
}

public class Rule4Sbox
{
    public string? outbound { get; set; }
    public string? server { get; set; }
    public bool? disable_cache { get; set; }
    public string? type { get; set; }
    public string? mode { get; set; }
    public bool? ip_is_private { get; set; }
    public string? client_subnet { get; set; }
    public int? rewrite_ttl { get; set; }
    public bool? invert { get; set; }
    public string? clash_mode { get; set; }
    public List<string>? inbound { get; set; }
    public List<string>? protocol { get; set; }
    public List<string>? network { get; set; }
    public List<int>? port { get; set; }
    public List<string>? port_range { get; set; }
    public List<string>? geosite { get; set; }
    public List<string>? domain { get; set; }
    public List<string>? domain_suffix { get; set; }
    public List<string>? domain_keyword { get; set; }
    public List<string>? domain_regex { get; set; }
    public List<string>? geoip { get; set; }
    public List<string>? ip_cidr { get; set; }
    public List<string>? source_ip_cidr { get; set; }
    public List<string>? process_name { get; set; }
    public List<string>? process_path { get; set; }
    public List<string>? rule_set { get; set; }
    public List<Rule4Sbox>? rules { get; set; }
    public string? action { get; set; }
    public string? strategy { get; set; }
    public List<string>? sniffer { get; set; }
    public string? rcode { get; set; }
    public List<int>? query_type { get; set; }
    public List<string>? answer { get; set; }
    public List<string>? ns { get; set; }
    public List<string>? extra { get; set; }
    public string? method { get; set; }
    public bool? no_drop { get; set; }
    public bool? source_ip_is_private { get; set; }
    public bool? ip_accept_any { get; set; }
    public int? source_port { get; set; }
    public List<string>? source_port_range { get; set; }
    public List<string>? network_type { get; set; }
    public bool? network_is_expensive { get; set; }
    public bool? network_is_constrained { get; set; }
    public List<string>? wifi_ssid { get; set; }
    public List<string>? wifi_bssid { get; set; }
    public bool? rule_set_ip_cidr_match_source { get; set; }
    public bool? rule_set_ip_cidr_accept_empty { get; set; }
    public Fragment4Sbox? tls_fragment { get; set; }
    public List<string>? preferred_by { get; set; }
    public string? match_response { get; set; } // or bool
    public string? tag { get; set; }
    public bool? race { get; set; }
    public bool? speculative { get; set; }
    public bool? route_only { get; set; }
}

public class Inbound4Sbox
{
    public string type { get; set; }
    public string tag { get; set; }
    public string listen { get; set; }
    public int? listen_port { get; set; }
    public string? interface_name { get; set; }
    public List<string>? address { get; set; }
    public int? mtu { get; set; }
    public bool? auto_route { get; set; }
    public bool? strict_route { get; set; }
    public string? dns_mode { get; set; }
    public List<User4Sbox> users { get; set; }
    public List<string>? route_exclude_address { get; set; }
}

public class User4Sbox
{
    public string username { get; set; }
    public string password { get; set; }
}

public class Outbound4Sbox : BaseServer4Sbox
{
    public List<string>? server_ports { get; set; }
    public string? uuid { get; set; }
    public string? security { get; set; }
    public int? alter_id { get; set; }
    public string? flow { get; set; }
    public string? hop_interval { get; set; }
    public string? hop_interval_max { get; set; }
    public int? up_mbps { get; set; }
    public int? down_mbps { get; set; }
    public string? auth_str { get; set; }
    public int? recv_window_conn { get; set; }
    public int? recv_window { get; set; }
    public bool? disable_mtu_discovery { get; set; }
    public int? insecure_concurrency { get; set; }
    public bool? udp_over_tcp { get; set; }
    public string? method { get; set; }
    public string? username { get; set; }
    public string? password { get; set; }
    public string? congestion_control { get; set; }
    public bool? quic { get; set; }
    public string? quic_congestion_control { get; set; }

    // "version" is a string for socks ("5") and an integer for snell (4 or 6);
    // a single JsonNode property carries both shapes. Two CLR properties mapped
    // to the same JSON name would break deserialize round-trips (DeepCopy).
    public JsonNode? version { get; set; }

    // "network" is a string for some outbounds and a list for mieru (["tcp"]).
    public JsonNode? network { get; set; }
    public string? packet_encoding { get; set; }
    public string? plugin { get; set; }
    public string? plugin_opts { get; set; }
    // "outbounds" is a list of tags for selector/urltest and a list
    // of leg objects for bond; a single JsonNode property carries
    // both shapes, as with "version" above.
    public JsonNode? outbounds { get; set; }
    public bool? interrupt_exist_connections { get; set; }
    public int? tolerance { get; set; }

    // snell
    public string? psk { get; set; }
    public string? userkey { get; set; }
    public bool? reuse { get; set; }
    public string? obfs_mode { get; set; }
    public string? obfs_host { get; set; }
    public string? mode { get; set; }

    // mieru
    public List<MieruPortBinding4Sbox>? portBindings { get; set; }
    public string? multiplexing { get; set; }
    public string? handshake_mode { get; set; }

    // sudoku
    public string? key { get; set; }
    public string? aead_method { get; set; }
    public int? padding_min { get; set; }
    public int? padding_max { get; set; }
    public string? table_type { get; set; }

    // trusttunnel
    public JsonNode? health_check { get; set; }

    // ssh
    public string? user { get; set; }
    public List<string>? private_key { get; set; }
    public List<string>? host_key { get; set; }

    // shadowquic / juicity
    public string? server_name { get; set; }
    public List<string>? alpn { get; set; }
    public bool? udp_over_stream { get; set; }
    public bool? zero_rtt_handshake { get; set; }
    public string? pinned_certchain_sha256 { get; set; }
    public JsonNode? underlay { get; set; }

    // gooserelay
    public List<string>? script_keys { get; set; }
    public string? tunnel_key { get; set; }
    public string? google_host { get; set; }
    public List<string>? sni { get; set; }

    // shadowsocksr; "obfs" itself is declared on DialFields4Sbox as a
    // JsonNode because hysteria2 carries an object there and
    // shadowsocksr a plain string
    public string? protocol { get; set; }
    public string? protocol_param { get; set; }
    public string? obfs_param { get; set; }

    // dns tunnels (dnstt/masterdns/soar); "mode" and "key" above are
    // shared with snell/sudoku. smart_pool is a bool here; the core also
    // accepts an object, which generated configs never emit.
    public string? domain { get; set; }
    public List<string>? domains { get; set; }
    public string? pubkey { get; set; }
    public string? public_key { get; set; }
    public List<string>? resolvers { get; set; }
    public bool? smart_pool { get; set; }
    [JsonPropertyName("record-type")] public string? record_type { get; set; }
    public string? utls { get; set; }
    public int? mtu { get; set; }
    public double? rps { get; set; }
    [JsonPropertyName("dnstt-compat")] public bool? dnstt_compat { get; set; }
    public string? encryption { get; set; }
    public string? balancing { get; set; }
    public int? packet_duplication { get; set; }
    public string? tcp { get; set; }

    // psiphon; no server fields, the core reaches the Psiphon network
    // itself. "config" is a base64 Psiphon config.
    public string? egress_region { get; set; }
    public string? protocol_mode { get; set; }
    public string? sponsor_id { get; set; }
    public string? propagation_channel_id { get; set; }
    public string? config { get; set; }

    // psiphon / tor
    public string? data_directory { get; set; }

    // tor; no server fields, the embedded Tor client connects itself.
    // Bridges ride in extra_args (one --Bridge pair each) because the
    // torrc map holds a single value per key.
    public string? executable_path { get; set; }
    public List<string>? extra_args { get; set; }
    public Dictionary<string, string>? torrc { get; set; }

    // call; no server fields, the platform and join link address
    // the call. "mode" above is shared with snell. Cookies are a
    // list of {name, value} objects.
    public string? platform { get; set; }
    public string? join_link { get; set; }
    public JsonNode? cookies { get; set; }
    public int? read_buffer { get; set; }
    public int? max_buffered_amount { get; set; }
    public long? memory_limit { get; set; }
    public string? credentials_path { get; set; }
}

public class MieruPortBinding4Sbox
{
    public string? protocol { get; set; }
    public string? portRange { get; set; }
    public int? port { get; set; }
}

public class Endpoints4Sbox : BaseServer4Sbox
{
    public bool? system { get; set; }
    public string? name { get; set; }
    public int? mtu { get; set; }
    public List<string>? address { get; set; }
    public string private_key { get; set; }
    public int? listen_port { get; set; }
    public string? udp_timeout { get; set; }
    public int? workers { get; set; }
    public List<Peer4Sbox> peers { get; set; }
    public string? username { get; set; }
    public string? password { get; set; }
    public string? path { get; set; }
    public Dictionary<string, List<string>>? headers { get; set; }

    // warp endpoint; the core registers a free account by itself, so
    // "profile" only carries an optional license, and server/server_port
    // (on the base class) an optional custom Cloudflare endpoint.
    // "mode" is shared with the snell outbound field name; endpoints
    // have their own class, so it is declared here as well.
    public string? mode { get; set; }
    public JsonObject? profile { get; set; }
    public string? unique_identifier { get; set; }
    public JsonObject? noise { get; set; }
    public JsonObject? scanner { get; set; }
    public JsonObject? masque { get; set; }

    // amneziawg endpoint; the obfuscation block. Peers ride in the
    // peers list above, with preshared_key set instead of the
    // wireguard endpoint's pre_shared_key.
    public JsonObject? awg { get; set; }

    // openvpn-client endpoint; "network" is the transport protocol
    // (udp/tcp/…), servers the remote list when there is more than
    // one. The tls block rides in the inherited tls field, whose
    // extra members below carry the OpenVPN shapes.
    public string? network { get; set; }
    public List<JsonObject>? servers { get; set; }
    public string? cipher { get; set; }
    public List<string>? data_ciphers { get; set; }
    public string? data_ciphers_fallback { get; set; }
    public string? auth { get; set; }

    // openconnect endpoint; server (on the base class) is the whole
    // server URL authority, there is no server_port.
    public string? flavor { get; set; }
    public string? auth_group { get; set; }
    public string? cookie { get; set; }
    public string? camouflage_secret { get; set; }
    public bool? no_udp { get; set; }
    public int? base_mtu { get; set; }
    public JsonObject? token { get; set; }

    // ikev2-client endpoint; hides the dialer transport object,
    // which endpoints never carry
    public new string? transport { get; set; }
    public string? local_id { get; set; }
    public string? remote_id { get; set; }
    public List<string>? certificate { get; set; }
    public string? pre_shared_key { get; set; }
    public List<string>? client_certificate { get; set; }
    public List<string>? client_key { get; set; }

    // sstp-client endpoint; host/path/username/password above
    public List<string>? auth_methods { get; set; }
    public bool? mppe { get; set; }
    public string? host { get; set; }
    public string? identity { get; set; }

    // tailscale endpoint; state_directory is generated per profile
    // at config time, never stored in the profile.
    public string? state_directory { get; set; }
    public string? auth_key { get; set; }
    public string? control_url { get; set; }
    public bool? ephemeral { get; set; }
    public string? hostname { get; set; }
    public bool? accept_routes { get; set; }
    public string? exit_node { get; set; }
    public bool? exit_node_allow_lan_access { get; set; }
    public List<string>? advertise_routes { get; set; }
    public bool? advertise_exit_node { get; set; }
    public List<string>? advertise_tags { get; set; }
}

public class Peer4Sbox
{
    public string address { get; set; }
    public int port { get; set; }
    public string public_key { get; set; }
    public string? pre_shared_key { get; set; }

    // amneziawg peer spelling of the same key
    public string? preshared_key { get; set; }
    public List<string> allowed_ips { get; set; }
    public int? persistent_keepalive_interval { get; set; }
    public List<int>? reserved { get; set; }
}

public class Tls4Sbox
{
    // Nullable so the OpenVPN/OpenConnect tls blocks, which have no
    // enabled member, can omit it.
    public bool? enabled { get; set; }
    public string? server_name { get; set; }
    public bool? insecure { get; set; }
    public List<string>? alpn { get; set; }
    public Utls4Sbox? utls { get; set; }
    public Reality4Sbox? reality { get; set; }
    public Fragment4Sbox? fragment { get; set; }
    public List<string>? certificate_sha256 { get; set; }
    public List<string>? certificate { get; set; }
    public Ech4Sbox? ech { get; set; }

    // client certificate material (sstp/openvpn/openconnect tls)
    public List<string>? client_certificate { get; set; }
    public List<string>? client_key { get; set; }

    // openvpn tls
    public string? server_name_type { get; set; }
    public List<string>? peer_fingerprint { get; set; }
    public string? remote_certificate_tls { get; set; }
    public JsonObject? control_wrap { get; set; }

    // openconnect tls
    public List<string>? certificate_authority { get; set; }
}

public class Ech4Sbox
{
    public bool enabled { get; set; }
    public List<string>? config { get; set; }
    public string? query_server_name { get; set; }
}

public class Multiplex4Sbox
{
    public bool enabled { get; set; }
    public string protocol { get; set; }
    public int? max_connections { get; set; }
    public int? min_streams { get; set; }
    public int? max_streams { get; set; }
    public bool? padding { get; set; }
}

public class Utls4Sbox
{
    public bool enabled { get; set; }
    public string fingerprint { get; set; }
}

public class Reality4Sbox
{
    public bool enabled { get; set; }
    public string public_key { get; set; }
    public string short_id { get; set; }
}

public class Fragment4Sbox
{
    public bool segment { get; set; }
    // public bool disorder { get; set; }
    public bool record { get; set; }
}

public class Transport4Sbox
{
    public string? type { get; set; }
    public JsonNode? host { get; set; }
    public string? path { get; set; }
    public Headers4Sbox? headers { get; set; }

    public string? service_name { get; set; }
    public string? idle_timeout { get; set; }
    public string? ping_timeout { get; set; }
    public bool? permit_without_stream { get; set; }
    public int? max_early_data { get; set; }
    public string? early_data_header_name { get; set; }
}

public class Headers4Sbox
{
    public string? Host { get; set; }

    [JsonPropertyName("User-Agent")]
    public string UserAgent { get; set; }
}

public class HyObfs4Sbox
{
    public string? type { get; set; }
    public string? password { get; set; }
    public int? min_packet_size { get; set; }
    public int? max_packet_size { get; set; }
}

public class HyRealm4Sbox
{
    public string? server_url { get; set; }
    public string? token { get; set; }
    public string? realm_id { get; set; }
    public List<string>? stun_servers { get; set; }
}

public class Server4Sbox : BaseServer4Sbox
{
    public string? inet4_range { get; set; }
    public string? inet6_range { get; set; }
    public string? client_subnet { get; set; }
    public new string? domain_resolver { get; set; }
    [JsonPropertyName("interface")] public string? Interface { get; set; }
    public string? path { get; set; }
    public Headers4Sbox? headers { get; set; }

    // public List<string>? path { get; set; } // hosts
    public Dictionary<string, List<string>>? predefined { get; set; }
}

public class Experimental4Sbox
{
    public CacheFile4Sbox? cache_file { get; set; }
    public V2ray_Api4Sbox? v2ray_api { get; set; }
    public Clash_Api4Sbox? clash_api { get; set; }
}

public class V2ray_Api4Sbox
{
    public string listen { get; set; }
    public Stats4Sbox stats { get; set; }
}

public class Clash_Api4Sbox
{
    public string? external_controller { get; set; }
    public bool? store_selected { get; set; }
}

public class Stats4Sbox
{
    public bool enabled { get; set; }
    public List<string>? inbounds { get; set; }
    public List<string>? outbounds { get; set; }
    public List<string>? users { get; set; }
}

public class CacheFile4Sbox
{
    public bool enabled { get; set; }
    public string? path { get; set; }
    public string? cache_id { get; set; }
    public bool? store_fakeip { get; set; }
}

public class Ruleset4Sbox
{
    public string? tag { get; set; }
    public string? type { get; set; }
    public string? format { get; set; }
    public string? path { get; set; }
    public string? url { get; set; }
    public string? http_client { get; set; }
    public string? update_interval { get; set; }
}

public class HttpClient4Sbox : BaseServer4Sbox;

public abstract class DialFields4Sbox
{
    public string? detour { get; set; }
    public string? bind_interface { get; set; }
    public string? inet4_bind_address { get; set; }
    public string? inet6_bind_address { get; set; }
    public int? routing_mark { get; set; }
    public bool? reuse_addr { get; set; }
    public string? netns { get; set; }
    public string? connect_timeout { get; set; }
    public bool? tcp_fast_open { get; set; }
    public bool? tcp_multi_path { get; set; }
    public bool? udp_fragment { get; set; }
    public Rule4Sbox? domain_resolver { get; set; } // or string
    public string? network_strategy { get; set; }
    public List<string>? network_type { get; set; }
    public List<string>? fallback_network_type { get; set; }
    public string? fallback_delay { get; set; }
    public Tls4Sbox? tls { get; set; }
    public Multiplex4Sbox? multiplex { get; set; }
    public Transport4Sbox? transport { get; set; }

    // "obfs" is an object for hysteria2 and a plain string for
    // shadowsocksr; a single JsonNode property carries both shapes, the
    // same approach as "version" and "network" on Outbound4Sbox.
    public JsonNode? obfs { get; set; }
    public HyRealm4Sbox? realm { get; set; }
}

public abstract class BaseServer4Sbox : DialFields4Sbox
{
    public string type { get; set; }
    public string tag { get; set; }
    public string? server { get; set; }
    public int? server_port { get; set; }
}
