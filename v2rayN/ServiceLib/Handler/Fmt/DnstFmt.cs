namespace ServiceLib.Handler.Fmt;

/// <summary>
/// dnst:// links of the dnst URL spec:
/// dnst://t.example.com/dnstt/socks?pubkey=&lt;hex&gt;#name
/// dnst://v.example.com/masterdns/socks?mkey=&lt;key&gt;&amp;encryption=5#name
/// The host is the tunnel domain, the path names the transport and the
/// backend behind it. The dnstt and vaydns transports import as DNSTT
/// profiles and masterdns as a MasterDNS profile; the socks backend maps
/// to the profile's backend SOCKS fields (user/password parameters), and
/// the masterdns custom backend to tcp mode. Other transports and
/// backends (slipstream, ssh, shadowsocks, reverse) have no profile type
/// here and are rejected rather than imported half-configured. The
/// base64-JSON form of the spec, with transport and backend objects, is
/// read the same way.
/// </summary>
public class DnstFmt : DnsTunnelFmt
{
    public static ProfileItem? Resolve(string str, out string msg)
    {
        msg = ResUI.ConfigurationFormatIncorrect;

        if (TryResolveBase64Json(str, Global.DnstProtocolShare, out var jsonRemarks) is { } json)
        {
            return ResolveJson(json, jsonRemarks);
        }

        var parsedUrl = Utils.TryUri(str);
        if (parsedUrl == null)
        {
            return null;
        }

        var segments = parsedUrl.AbsolutePath.Split('/',
            StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length < 2)
        {
            return null;
        }
        var transport = segments[0].ToLowerInvariant();
        var backend = segments[1].ToLowerInvariant();
        var query = Utils.ParseQueryString(parsedUrl.Query);
        var remarks = parsedUrl.GetComponents(UriComponents.Fragment, UriFormat.Unescaped);
        var domain = parsedUrl.IdnHost;

        return transport switch
        {
            "dnstt" or "vaydns" => backend == "socks"
                ? ResolveDnstt(domain, remarks, query)
                : null,
            "masterdns" => backend is "socks" or "custom"
                ? ResolveMasterDns(domain, remarks, query, backend)
                : null,
            _ => null,
        };
    }

    private static ProfileItem ResolveDnstt(string domain, string remarks,
        NameValueCollection query)
    {
        ProfileItem item = new()
        {
            ConfigType = EConfigType.DNSTT,
            Remarks = remarks,
            Address = domain,
            Port = Global.DnsTunnelPort,
            Username = GetQueryValue(query, "user"),
            Password = FirstQueryValue(query, "pubkey", "pk", "public_key"),
        };
        item.SetProtocolExtra(item.GetProtocolExtra() with
        {
            DnsResolvers = NormalizeList(FirstQueryValue(query, "resolver", "resolvers")) ?? "auto",
            DnsSmartPool = SmartPoolFromQuery(query),
            DnsSocksPassword = GetQueryValue(query, "password").NullIfEmpty(),
            DnsttRecordType = FirstQueryValue(query, "record-type", "record_type").NullIfEmpty()
                ?.ToLowerInvariant(),
            DnsttUtls = GetQueryValue(query, "utls").NullIfEmpty(),
            DnsttCompat = GetQueryBool(query, "dnstt-compat", "dnstt_compat", "compat") == true
                ? true : null,
        });
        return item;
    }

    private static ProfileItem ResolveMasterDns(string domain, string remarks,
        NameValueCollection query, string backend)
    {
        ProfileItem item = new()
        {
            ConfigType = EConfigType.MasterDNS,
            Remarks = remarks,
            Address = NormalizeList(FirstQueryValue(query, "domains", "domain")) ?? domain,
            Port = Global.DnsTunnelPort,
            Username = GetQueryValue(query, "user"),
            Password = FirstQueryValue(query, "mkey", "key", "encryption_key"),
        };
        item.SetProtocolExtra(item.GetProtocolExtra() with
        {
            DnsResolvers = NormalizeList(FirstQueryValue(query, "resolvers", "resolver")) ?? "auto",
            DnsSmartPool = SmartPoolFromQuery(query),
            DnsSocksPassword = GetQueryValue(query, "password").NullIfEmpty(),
            MasterDnsEncryption = MasterDnsFmt.NormalizeEncryption(
                GetQueryValue(query, "encryption")),
            MasterDnsMode = backend == "custom" ? "tcp" : "socks5",
            MasterDnsBalancing = MasterDnsFmt.NormalizeBalancing(
                GetQueryValue(query, "balancing")),
        });
        return item;
    }

    private static ProfileItem? ResolveJson(JsonObject json, string remarks)
    {
        var transport = json["transport"] as JsonObject;
        var backend = json["backend"] as JsonObject;
        if (transport == null || backend == null)
        {
            return null;
        }
        var transportType = JsonValue(transport, "type").ToLowerInvariant();
        var backendType = JsonValue(backend, "type").ToLowerInvariant();
        var domain = JsonValue(transport, "domain");
        var name = remarks.NullIfEmpty() ?? JsonValue(json, "tag", "name", "remarks");

        switch (transportType)
        {
            case "dnstt" or "vaydns" when backendType == "socks":
                {
                    ProfileItem item = new()
                    {
                        ConfigType = EConfigType.DNSTT,
                        Remarks = name,
                        Address = domain,
                        Port = Global.DnsTunnelPort,
                        Username = JsonValue(backend, "user", "username"),
                        Password = JsonValue(transport, "pubkey", "public_key", "pk"),
                    };
                    item.SetProtocolExtra(item.GetProtocolExtra() with
                    {
                        DnsResolvers = JsonList(transport, "resolvers", "resolver") ?? "auto",
                        DnsSocksPassword = JsonValue(backend, "password").NullIfEmpty(),
                        DnsttRecordType = JsonValue(transport, "record-type", "record_type")
                            .NullIfEmpty()?.ToLowerInvariant(),
                    });
                    return item;
                }
            case "masterdns" when backendType is "socks" or "custom":
                {
                    ProfileItem item = new()
                    {
                        ConfigType = EConfigType.MasterDNS,
                        Remarks = name,
                        Address = JsonList(transport, "domains", "domain") ?? domain,
                        Port = Global.DnsTunnelPort,
                        Username = JsonValue(backend, "user", "username"),
                        Password = JsonValue(transport, "mkey", "key", "encryption_key"),
                    };
                    item.SetProtocolExtra(item.GetProtocolExtra() with
                    {
                        DnsResolvers = JsonList(transport, "resolvers", "resolver") ?? "auto",
                        DnsSocksPassword = JsonValue(backend, "password").NullIfEmpty(),
                        MasterDnsEncryption = MasterDnsFmt.NormalizeEncryption(
                            JsonValue(transport, "encryption")),
                        MasterDnsMode = backendType == "custom" ? "tcp" : "socks5",
                    });
                    return item;
                }
            default:
                return null;
        }
    }
}
