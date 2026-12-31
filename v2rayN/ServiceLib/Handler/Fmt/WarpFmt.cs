namespace ServiceLib.Handler.Fmt;

/// <summary>
/// WARP share links, in the form other clients write:
/// warp://License@IP:port?ifp=n1-n2&amp;ifps=s1-s2&amp;ifpd=d1-d2&amp;ifpm=mode#name
/// The license (a WARP+ key) is the userinfo and may be left out; the
/// core registers a free account by itself. The host is a custom
/// Cloudflare endpoint address, or auto/auto4/auto6 when Cloudflare
/// assigns one. ifp/ifps/ifpd are the fake-packet noise count, size
/// and delay ranges, ifpm the noise mode. Optional parameters this
/// client adds: mode (auto/wg/awg/masque), mtu, scanner=1 and vhttp
/// (auto/h3/h2, the MASQUE HTTP version). A "&amp;&amp;detour=warp://..."
/// chain (WARP in WARP) cannot fit one profile; the outer link is
/// imported and the detour is dropped.
/// </summary>
public class WarpFmt : ServerlessFmt
{
    public static ProfileItem? Resolve(string str, out string msg)
    {
        msg = ResUI.ConfigurationFormatIncorrect;

        var parsedUrl = TryUriAllowEmptyHost(str);
        if (parsedUrl == null)
        {
            return null;
        }

        var query = Utils.ParseQueryString(parsedUrl.Query);
        var address = HostOf(parsedUrl);
        var port = parsedUrl.Port > 0 ? parsedUrl.Port : 0;

        // endpoint=1.2.3.4:2408 as an alternative to the host part.
        var endpoint = GetQueryValue(query, "endpoint").TrimEx();
        if (endpoint.IsNotEmpty() && IsAutoAddress(address))
        {
            var hostPort = SplitHostPort(endpoint);
            address = hostPort.Address;
            if (port <= 0)
            {
                port = hostPort.Port;
            }
        }
        if (address.Equals("auto", StringComparison.OrdinalIgnoreCase))
        {
            address = string.Empty;
        }

        ProfileItem item = new()
        {
            ConfigType = EConfigType.WARP,
            Remarks = RemarksOf(parsedUrl),
            Address = address,
            Port = port,
        };
        item.SetProtocolExtra(item.GetProtocolExtra() with
        {
            WarpLicense = Utils.UrlDecode(parsedUrl.UserInfo).NullIfEmpty()
                ?? GetQueryValue(query, "license").NullIfEmpty(),
            WarpMode = NormalizeMode(FirstQueryValue(query, "mode", "tunnel")),
            WarpMtu = int.TryParse(GetQueryValue(query, "mtu"), out var mtu) && mtu > 0
                ? mtu : null,
            WarpNoiseCount = NormalizeRange(GetQueryValue(query, "ifp")),
            WarpNoiseSize = NormalizeRange(GetQueryValue(query, "ifps")),
            WarpNoiseDelay = NormalizeRange(GetQueryValue(query, "ifpd")),
            WarpNoiseMode = NormalizeNoiseMode(GetQueryValue(query, "ifpm")),
            WarpScanner = GetQueryBool(query, "scanner", "scan") == true ? true : null,
            WarpVhttp = NormalizeVhttp(FirstQueryValue(query, "vhttp", "transport")),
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
        var dicQuery = new Dictionary<string, string>();
        AddQuery(dicQuery, "ifp", NormalizeRange(protocolExtra.WarpNoiseCount));
        AddQuery(dicQuery, "ifps", NormalizeRange(protocolExtra.WarpNoiseSize));
        AddQuery(dicQuery, "ifpd", NormalizeRange(protocolExtra.WarpNoiseDelay));
        AddQuery(dicQuery, "ifpm", NormalizeNoiseMode(protocolExtra.WarpNoiseMode));
        AddQuery(dicQuery, "mode", NormalizeMode(protocolExtra.WarpMode));
        if (protocolExtra.WarpMtu > 0)
        {
            dicQuery["mtu"] = protocolExtra.WarpMtu.Value.ToString();
        }
        if (protocolExtra.WarpScanner == true)
        {
            dicQuery["scanner"] = "1";
        }
        var vhttp = NormalizeVhttp(protocolExtra.WarpVhttp);
        if (vhttp.IsNotEmpty() && vhttp != "auto")
        {
            dicQuery["vhttp"] = vhttp;
        }

        var address = item.Address.TrimEx();
        var authority = address.IsNullOrEmpty() ? "auto" : GetIpv6(address);
        if (item.Port > 0 && !IsAutoAddress(address))
        {
            authority = $"{authority}:{item.Port}";
        }
        if (protocolExtra.WarpLicense.IsNotEmpty())
        {
            authority = $"{Utils.UrlEncode(protocolExtra.WarpLicense)}@{authority}";
        }
        return BuildUri(EConfigType.WARP, authority, dicQuery, item);
    }

    internal static bool IsAutoAddress(string? address)
    {
        return address.IsNullOrEmpty()
            || address.Equals("auto", StringComparison.OrdinalIgnoreCase)
            || address.Equals("auto4", StringComparison.OrdinalIgnoreCase)
            || address.Equals("auto6", StringComparison.OrdinalIgnoreCase);
    }

    internal static string? NormalizeMode(string? value)
    {
        return value?.TrimEx().ToLowerInvariant() switch
        {
            "auto" => "auto",
            "wg" or "wireguard" => "wg",
            "awg" or "amneziawg" => "awg",
            "masque" => "masque",
            _ => null,
        };
    }

    /// <summary>
    /// Noise modes of a warp:// link. Older links carry m1-m6 and
    /// h.../g... modes; current cores treat those like the standard
    /// m4 noise, so they are normalized to it.
    /// </summary>
    internal static string? NormalizeNoiseMode(string? value)
    {
        var mode = value?.TrimEx().ToLowerInvariant();
        if (mode.IsNullOrEmpty())
        {
            return null;
        }
        if (Global.WarpNoiseModes.Contains(mode))
        {
            return mode;
        }
        if (mode.Length == 2 && mode[0] == 'm' && char.IsAsciiDigit(mode[1])
            || mode.StartsWith('h') || mode.StartsWith('g'))
        {
            return "m4";
        }
        return null;
    }

    internal static string? NormalizeVhttp(string? value)
    {
        var vhttp = value?.TrimEx().ToLowerInvariant();
        return vhttp.IsNotEmpty() && Global.WarpVhttpModes.Contains(vhttp)
            ? vhttp
            : null;
    }

    /// <summary>
    /// A noise range as written in a link: "40" or "40-80".
    /// </summary>
    internal static string? NormalizeRange(string? value)
    {
        var range = value?.TrimEx();
        if (range.IsNullOrEmpty())
        {
            return null;
        }
        var parts = range.Split('-');
        if (parts.Length > 2
            || parts.Any(part => !int.TryParse(part.TrimEx(), out var number) || number < 0))
        {
            return null;
        }
        return string.Join("-", parts.Select(part => part.TrimEx()));
    }

    private static (string Address, int Port) SplitHostPort(string endpoint)
    {
        if (endpoint.StartsWith('['))
        {
            var close = endpoint.IndexOf(']');
            if (close > 0)
            {
                var address = endpoint[1..close];
                var rest = endpoint[(close + 1)..];
                return rest.StartsWith(':')
                    && int.TryParse(rest[1..], out var ipv6Port) && ipv6Port > 0
                    ? (address, ipv6Port)
                    : (address, 0);
            }
        }
        var split = endpoint.LastIndexOf(':');
        if (split > 0 && int.TryParse(endpoint[(split + 1)..], out var port) && port > 0)
        {
            return (endpoint[..split], port);
        }
        return (endpoint, 0);
    }
}
