namespace ServiceLib.Handler.Fmt;

/// <summary>
/// MasterDNS share links:
/// masterdns://v.example.com?key=&lt;key&gt;&amp;resolvers=8.8.8.8,1.1.1.1&amp;encryption=xor#name
/// The host is the tunnel domain (several domains ride in a domains=
/// parameter), key the server encryption key, which may also sit in the
/// userinfo (masterdns://&lt;key&gt;@v.example.com?...). encryption is
/// none/xor/chacha20/aes-128-gcm/aes-192-gcm/aes-256-gcm or its number 0
/// to 5; mode is socks5 (default) or tcp. Optional parameters: balancing,
/// packet_duplication, smart_pool=0 and socks-user/socks-password for tcp
/// mode. A missing resolver list means "auto" discovery. The base64 forms
/// are read too: a MasterDnsVPN client JSON config (DOMAINS,
/// ENCRYPTION_KEY, DATA_ENCRYPTION_METHOD, PROTOCOL_TYPE, RESOLVERS, ...)
/// and a WhiteDNS profile JSON.
/// </summary>
public class MasterDnsFmt : DnsTunnelFmt
{
    public static ProfileItem? Resolve(string str, out string msg)
    {
        msg = ResUI.ConfigurationFormatIncorrect;

        if (TryResolveBase64Json(str, Global.ProtocolShares[EConfigType.MasterDNS],
                out var jsonRemarks) is { } json)
        {
            return ResolveJson(json, jsonRemarks);
        }

        var parsedUrl = Utils.TryUri(str);
        if (parsedUrl == null)
        {
            return null;
        }

        var query = Utils.ParseQueryString(parsedUrl.Query);
        var domains = NormalizeList(FirstQueryValue(query, "domains", "domain"))
            ?? parsedUrl.IdnHost;
        ProfileItem item = new()
        {
            ConfigType = EConfigType.MasterDNS,
            Remarks = parsedUrl.GetComponents(UriComponents.Fragment, UriFormat.Unescaped),
            Address = domains,
            Port = Global.DnsTunnelPort,
            Username = FirstQueryValue(query, "socks-user", "socks_user"),
            Password = FirstQueryValue(query, "key", "mkey", "encryption_key")
                .NullIfEmpty() ?? Utils.UrlDecode(parsedUrl.UserInfo),
        };
        item.SetProtocolExtra(item.GetProtocolExtra() with
        {
            DnsResolvers = NormalizeList(FirstQueryValue(query, "resolvers", "resolver")) ?? "auto",
            DnsSmartPool = SmartPoolFromQuery(query),
            DnsSocksPassword = FirstQueryValue(query, "socks-password", "socks_password").NullIfEmpty(),
            MasterDnsEncryption = NormalizeEncryption(GetQueryValue(query, "encryption")),
            MasterDnsMode = NormalizeMode(GetQueryValue(query, "mode")),
            MasterDnsBalancing = NormalizeBalancing(GetQueryValue(query, "balancing")),
            MasterDnsPacketDuplication = int.TryParse(
                FirstQueryValue(query, "packet_duplication", "packet-duplication"),
                out var duplication) && duplication > 0 ? duplication : null,
        });

        return item;
    }

    private static ProfileItem ResolveJson(JsonObject json, string remarks)
    {
        var domains = JsonList(json, "DOMAINS", "domains", "domain", "DOMAIN") ?? string.Empty;
        ProfileItem item = new()
        {
            ConfigType = EConfigType.MasterDNS,
            Remarks = remarks.NullIfEmpty()
                ?? JsonValue(json, "name", "remarks", "tag"),
            Address = domains,
            Port = Global.DnsTunnelPort,
            Username = JsonValue(json, "socksUser", "socks_user"),
            Password = JsonValue(json, "ENCRYPTION_KEY", "encryption_key", "key", "mkey"),
        };
        item.SetProtocolExtra(item.GetProtocolExtra() with
        {
            DnsResolvers = JsonList(json, "RESOLVERS", "resolvers", "resolver") ?? "auto",
            DnsSocksPassword = JsonValue(json, "socksPassword", "socks_password").NullIfEmpty(),
            MasterDnsEncryption = NormalizeEncryption(
                JsonValue(json, "DATA_ENCRYPTION_METHOD", "encryption")),
            MasterDnsMode = NormalizeMode(JsonValue(json, "PROTOCOL_TYPE", "mode")),
            MasterDnsBalancing = NormalizeBalancing(
                JsonValue(json, "RESOLVER_BALANCING_STRATEGY", "balancing")),
            MasterDnsPacketDuplication = int.TryParse(
                JsonValue(json, "PACKET_DUPLICATION", "packet_duplication"),
                out var duplication) && duplication > 0 ? duplication : null,
        });
        return item;
    }

    public static string? ToUri(ProfileItem? item)
    {
        if (item == null)
        {
            return null;
        }
        var protocolExtra = item.GetProtocolExtra();
        var domains = SplitList(item.Address);
        var host = domains.FirstOrDefault() ?? string.Empty;
        var dicQuery = new Dictionary<string, string>();
        if (domains.Count > 1)
        {
            AddListQuery(dicQuery, "domains", item.Address);
        }
        AddQuery(dicQuery, "key", item.Password);
        AddListQuery(dicQuery, "resolvers", protocolExtra.DnsResolvers);
        AddQuery(dicQuery, "encryption", protocolExtra.MasterDnsEncryption);
        AddQuery(dicQuery, "mode", protocolExtra.MasterDnsMode);
        AddQuery(dicQuery, "balancing", protocolExtra.MasterDnsBalancing);
        if (protocolExtra.MasterDnsPacketDuplication > 0)
        {
            dicQuery["packet_duplication"] =
                protocolExtra.MasterDnsPacketDuplication.Value.ToString();
        }
        AddSmartPoolQuery(dicQuery, protocolExtra.DnsSmartPool);
        AddQuery(dicQuery, "socks-user", item.Username);
        AddQuery(dicQuery, "socks-password", protocolExtra.DnsSocksPassword);

        return BuildUri(EConfigType.MasterDNS, host, dicQuery, item);
    }

    /// <summary>
    /// Encryption as a name: a number 0 to 5 maps through
    /// <see cref="Global.MasterDnsEncryptions" />, a name is kept
    /// lowercased, and an empty value stays empty for the core default.
    /// </summary>
    internal static string? NormalizeEncryption(string? value)
    {
        var text = value?.TrimEx().ToLowerInvariant().NullIfEmpty();
        if (text == null)
        {
            return null;
        }
        return int.TryParse(text, out var number)
            && number >= 0 && number < Global.MasterDnsEncryptions.Count
            ? Global.MasterDnsEncryptions[number]
            : text;
    }

    internal static string? NormalizeMode(string? value)
    {
        var text = value?.TrimEx().ToLowerInvariant().NullIfEmpty();
        return text switch
        {
            null => null,
            "socks" => "socks5",
            "custom" => "tcp",
            // Client config files carry the mode as a number whose mapping
            // is not part of the link format; fall back to the default
            // instead of storing a value validation would reject.
            _ when int.TryParse(text, out _) => null,
            _ => text,
        };
    }

    internal static string? NormalizeBalancing(string? value)
    {
        var text = value?.TrimEx().ToLowerInvariant().NullIfEmpty();
        if (text == null)
        {
            return null;
        }
        return int.TryParse(text, out var number)
            && number >= 1 && number <= Global.MasterDnsBalancingModes.Count
            ? Global.MasterDnsBalancingModes[number - 1]
            : text;
    }
}
