namespace ServiceLib.Handler.Fmt;

/// <summary>
/// Shared pieces of the VPN endpoint share links (AmneziaWG, OpenVPN,
/// OpenConnect, IKEv2, SSTP, Tailscale). All of them generate sing-box
/// endpoints, not outbounds. Certificate and key material rides in
/// query parameters as base64url-encoded PEM text, so a link stays a
/// single line.
/// </summary>
public class EndpointFmt : BaseFmt
{
    protected static string EncodeMaterial(string? pem)
    {
        if (pem.IsNullOrEmpty())
        {
            return string.Empty;
        }
        return Convert.ToBase64String(Encoding.UTF8.GetBytes(pem.Trim()))
            .Replace('+', '-').Replace('/', '_').TrimEnd('=');
    }

    protected static string? DecodeMaterial(string? value)
    {
        var text = value?.TrimEx();
        if (text.IsNullOrEmpty())
        {
            return null;
        }
        if (text.Contains("-----BEGIN", StringComparison.Ordinal))
        {
            return text;
        }
        var decoded = Utils.Base64Decode(text);
        return decoded.IsNotEmpty() ? decoded.Trim() : null;
    }

    protected static void AddMaterialQuery(Dictionary<string, string> dicQuery, string key, string? pem)
    {
        if (pem.IsNotEmpty())
        {
            dicQuery[key] = EncodeMaterial(pem);
        }
    }

    protected static void AddBoolQuery(Dictionary<string, string> dicQuery, string key, bool? value)
    {
        if (value == true)
        {
            dicQuery[key] = "1";
        }
    }

    protected static int? QueryInt(NameValueCollection query, params string[] keys)
    {
        var value = FirstQueryValue(query, keys);
        return int.TryParse(value, out var number) && number > 0 ? number : null;
    }

    /// <summary>
    /// The common user:password@host:port[/path] authority of the
    /// OpenConnect, IKEv2 and SSTP links. A missing port takes the
    /// protocol default.
    /// </summary>
    protected static ProfileItem? ResolveUserPassLink(string str, EConfigType configType,
        int defaultPort, out Uri? url, out NameValueCollection query)
    {
        url = Utils.TryUri(str);
        query = new NameValueCollection();
        if (url == null || url.IdnHost.IsNullOrEmpty())
        {
            return null;
        }
        query = Utils.ParseQueryString(url.Query);
        var item = new ProfileItem
        {
            ConfigType = configType,
            Address = url.IdnHost,
            Port = url.Port > 0 ? url.Port : defaultPort,
            Remarks = url.GetComponents(UriComponents.Fragment, UriFormat.Unescaped),
            Sni = GetQueryDecoded(query, "sni"),
            AllowInsecure = GetQueryBool(query, "insecure", "allow_insecure") == true
                ? Global.StringTrue : string.Empty,
        };
        ParseUserInfo(url, item);
        if (item.Username.IsNullOrEmpty())
        {
            item.Username = GetQueryDecoded(query, "username", GetQueryDecoded(query, "user"));
        }
        if (item.Password.IsNullOrEmpty())
        {
            item.Password = GetQueryDecoded(query, "password", GetQueryDecoded(query, "pass"));
        }
        return item;
    }

    protected static string BuildUserPassUri(EConfigType configType, ProfileItem item,
        string path, Dictionary<string, string> dicQuery)
    {
        var authority = $"{BuildUserInfo(item)}@{GetIpv6(item.Address)}:{item.Port}{path}";
        return ServerlessFmt.BuildUri(configType, authority, dicQuery, item);
    }

    protected static string PathOf(Uri url)
    {
        var path = url.AbsolutePath;
        return path is "" or "/" ? string.Empty : Uri.UnescapeDataString(path);
    }

    protected static string EncodePath(string? path)
    {
        var value = path?.TrimEx();
        if (value.IsNullOrEmpty())
        {
            return string.Empty;
        }
        if (!value.StartsWith('/'))
        {
            value = "/" + value;
        }
        return string.Join("/", value.Split('/').Select(Utils.UrlEncode));
    }

    protected static void AddTlsQuery(Dictionary<string, string> dicQuery, ProfileItem item)
    {
        AddQuery(dicQuery, "sni", item.Sni);
        if (item.GetAllowInsecure())
        {
            dicQuery["insecure"] = "1";
        }
    }
}
