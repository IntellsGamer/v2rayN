namespace ServiceLib.Handler.Fmt;

public class GooseRelayFmt : BaseFmt
{
    // System.Uri rejects an empty authority host, so links without a Google
    // front address are parsed with this placeholder and cleared afterwards.
    private const string EmptyHostPlaceholder = "gooserelay.invalid";

    public static ProfileItem? Resolve(string str, out string msg)
    {
        msg = ResUI.ConfigurationFormatIncorrect;

        var parsedUrl = Utils.TryUri(str) ?? TryUriWithPlaceholderHost(str);
        if (parsedUrl == null)
        {
            return null;
        }

        var query = Utils.ParseQueryString(parsedUrl.Query);
        var address = parsedUrl.IdnHost;
        if (address == EmptyHostPlaceholder)
        {
            address = string.Empty;
        }
        var port = parsedUrl.Port > 0 ? parsedUrl.Port : 443;
        if (address.IsNullOrEmpty())
        {
            address = GetQueryValue(query, "google_host").TrimEx();
            // google_host may carry its own port when the authority has none.
            var hostPort = address.Split(':', 2);
            if (hostPort.Length == 2 && int.TryParse(hostPort[1], out var googlePort) && googlePort > 0)
            {
                address = hostPort[0];
                if (parsedUrl.Port <= 0)
                {
                    port = googlePort;
                }
            }
        }

        ProfileItem item = new()
        {
            ConfigType = EConfigType.GooseRelay,
            Remarks = parsedUrl.GetComponents(UriComponents.Fragment, UriFormat.Unescaped),
            Address = address,
            Port = port,
            // The tunnel key is the whole userinfo.
            Password = Utils.UrlDecode(parsedUrl.UserInfo),
        };
        if (item.Password.IsNullOrEmpty())
        {
            item.Password = FirstQueryValue(query, "key", "tunnel_key");
        }
        item.SetProtocolExtra(item.GetProtocolExtra() with
        {
            GooseScriptKeys = NormalizeList(FirstQueryValue(query, "script", "script_keys"), extractScriptIds: true),
            GooseSni = NormalizeList(GetQueryValue(query, "sni"), extractScriptIds: false),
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
        AddListQuery(dicQuery, "script", protocolExtra.GooseScriptKeys);
        AddListQuery(dicQuery, "sni", protocolExtra.GooseSni);

        if (item.Address.IsNotEmpty())
        {
            return ToUriEncodedUserInfo(EConfigType.GooseRelay, item.Address,
                item.Port > 0 ? item.Port : 443,
                Utils.UrlEncode(item.Password), dicQuery, GetRemark(item));
        }

        // No Google front address: the core uses its default, and the link
        // keeps the empty authority that Resolve reads back.
        var query = dicQuery.Count > 0
            ? "?" + string.Join("&", dicQuery.Select(x => x.Key + "=" + x.Value).ToArray())
            : string.Empty;
        return $"{Global.ProtocolShares[EConfigType.GooseRelay]}{Utils.UrlEncode(item.Password)}@{query}{GetRemark(item)}";
    }

    private static Uri? TryUriWithPlaceholderHost(string str)
    {
        var schemeEnd = str.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd < 0)
        {
            return null;
        }
        var authorityStart = schemeEnd + 3;
        if (authorityStart < str.Length && str[authorityStart] is '?' or '#')
        {
            return Utils.TryUri(str.Insert(authorityStart, EmptyHostPlaceholder));
        }
        var at = str.IndexOf('@', authorityStart);
        if (at >= 0 && (at == str.Length - 1 || str[at + 1] is '?' or '#'))
        {
            return Utils.TryUri(str.Insert(at + 1, EmptyHostPlaceholder));
        }
        return null;
    }

    /// <summary>
    /// Split a comma-joined value, trim entries, drop empties and re-join.
    /// Script entries may be Apps Script deployment URLs; only the
    /// deployment ID is kept.
    /// </summary>
    internal static string? NormalizeList(string? value, bool extractScriptIds)
    {
        if (value.IsNullOrEmpty())
        {
            return null;
        }
        var entries = value.Split(',')
            .Select(entry => entry.TrimEx())
            .Select(entry => extractScriptIds ? ExtractScriptId(entry) : entry)
            .Where(entry => entry.IsNotEmpty())
            .ToList();
        return entries.Count > 0 ? string.Join(",", entries) : null;
    }

    private static string ExtractScriptId(string entry)
    {
        const string marker = "/macros/s/";
        var start = entry.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
        if (start < 0)
        {
            return entry;
        }
        var rest = entry[(start + marker.Length)..];
        var end = rest.IndexOf('/');
        return end >= 0 ? rest[..end] : rest;
    }

    private static void AddListQuery(Dictionary<string, string> dicQuery, string key, string? value)
    {
        var normalized = NormalizeList(value, extractScriptIds: false);
        if (normalized.IsNotEmpty())
        {
            // Entries are encoded individually so the commas stay literal,
            // matching the link shape other clients emit.
            dicQuery[key] = string.Join(",", normalized.Split(',').Select(Utils.UrlEncode));
        }
    }
}
