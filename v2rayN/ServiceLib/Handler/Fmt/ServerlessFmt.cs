namespace ServiceLib.Handler.Fmt;

/// <summary>
/// Shared pieces of the serverless share links (psiphon, tor, warp):
/// these profiles connect to a network the core reaches by itself, so
/// a link may have no host at all (tor://#name) or a placeholder host
/// that is not a dial target (psiphon://auto#name, warp://auto#name).
/// </summary>
public class ServerlessFmt : BaseFmt
{
    // System.Uri rejects an empty authority host, so links without one
    // are parsed with this placeholder and cleared afterwards.
    private const string EmptyHostPlaceholder = "serverless.invalid";

    internal static Uri? TryUriAllowEmptyHost(string str)
    {
        var parsedUrl = Utils.TryUri(str);
        if (parsedUrl != null)
        {
            return parsedUrl;
        }

        var schemeEnd = str.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd < 0)
        {
            return null;
        }
        var authorityStart = schemeEnd + 3;
        if (authorityStart >= str.Length || str[authorityStart] is '?' or '#')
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

    internal static string HostOf(Uri parsedUrl)
    {
        var host = parsedUrl.IdnHost;
        return host == EmptyHostPlaceholder ? string.Empty : host;
    }

    /// <summary>
    /// The profile name from the fragment. A warp:// link may chain a
    /// second WARP with "&amp;&amp;detour=warp://..."; a single profile
    /// cannot hold the chain, so the outer link is imported and the
    /// detour part is dropped from the name.
    /// </summary>
    internal static string RemarksOf(Uri parsedUrl)
    {
        var remarks = parsedUrl.GetComponents(UriComponents.Fragment, UriFormat.Unescaped);
        var detour = remarks.IndexOf("&&detour=", StringComparison.OrdinalIgnoreCase);
        return detour >= 0 ? remarks[..detour] : remarks;
    }

    internal static string BuildUri(EConfigType configType, string authority,
        Dictionary<string, string> dicQuery, ProfileItem item)
    {
        var query = dicQuery.Count > 0
            ? "?" + string.Join("&", dicQuery.Select(x => x.Key + "=" + x.Value).ToArray())
            : string.Empty;
        return $"{Global.ProtocolShares[configType]}{authority}{query}{GetRemark(item)}";
    }

    /// <summary>
    /// Split a comma-joined value, trim entries, drop empties and re-join.
    /// </summary>
    internal static string? NormalizeList(string? value)
    {
        if (value.IsNullOrEmpty())
        {
            return null;
        }
        var entries = value.Split(',')
            .Select(entry => entry.TrimEx())
            .Where(entry => entry.IsNotEmpty())
            .ToList();
        return entries.Count > 0 ? string.Join(",", entries) : null;
    }

    internal static void AddListQuery(Dictionary<string, string> dicQuery, string key, string? value)
    {
        var normalized = NormalizeList(value);
        if (normalized.IsNotEmpty())
        {
            // Entries are encoded individually so the commas stay literal.
            dicQuery[key] = string.Join(",", normalized.Split(',').Select(Utils.UrlEncode));
        }
    }
}
