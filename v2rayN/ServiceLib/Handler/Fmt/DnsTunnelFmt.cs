namespace ServiceLib.Handler.Fmt;

/// <summary>
/// Shared pieces of the DNS tunnel share links (dnstt, masterdns, soar and
/// the dnst URL spec): comma-joined resolver lists, the smart_pool flag and
/// the base64-JSON profile forms other clients export. A tunnel profile is
/// addressed by its tunnel domain; the port is fixed and never written to a
/// link.
/// </summary>
public class DnsTunnelFmt : BaseFmt
{
    /// <summary>
    /// Split a comma-joined value, trim entries, drop empties and re-join.
    /// </summary>
    internal static string? NormalizeList(string? value)
    {
        var entries = SplitList(value);
        return entries.Count > 0 ? string.Join(",", entries) : null;
    }

    internal static List<string> SplitList(string? value)
    {
        if (value.IsNullOrEmpty())
        {
            return [];
        }
        return value.Split(',')
            .Select(entry => entry.TrimEx())
            .Where(entry => entry.IsNotEmpty())
            .ToList();
    }

    internal static void AddListQuery(Dictionary<string, string> dicQuery, string key, string? value)
    {
        var normalized = NormalizeList(value);
        if (normalized.IsNotEmpty())
        {
            // Entries are encoded individually so the commas stay literal,
            // matching the link shape other clients emit. A resolver entry
            // may itself be a URL (DoH), which the encoding keeps intact.
            dicQuery[key] = string.Join(",", normalized.Split(',').Select(Utils.UrlEncode));
        }
    }

    /// <summary>
    /// The smart_pool flag as written in a link: only an explicit off value
    /// is kept, because the core default is on for every DNS tunnel.
    /// </summary>
    internal static bool? SmartPoolFromQuery(NameValueCollection query)
    {
        return GetQueryBool(query, "smart_pool", "smart-pool") == false ? false : null;
    }

    internal static void AddSmartPoolQuery(Dictionary<string, string> dicQuery, bool? smartPool)
    {
        if (smartPool == false)
        {
            dicQuery["smart_pool"] = "0";
        }
    }

    internal static string BuildUri(EConfigType configType, string host,
        Dictionary<string, string> dicQuery, ProfileItem item)
    {
        var query = dicQuery.Count > 0
            ? "?" + string.Join("&", dicQuery.Select(x => x.Key + "=" + x.Value).ToArray())
            : string.Empty;
        return $"{Global.ProtocolShares[configType]}{host}{query}{GetRemark(item)}";
    }

    /// <summary>
    /// The payload of a base64-JSON link form, or null when the link is the
    /// plain URL form. The payload is read from the raw link text because
    /// Uri parsing lowercases the host and would corrupt the base64. A
    /// payload never contains a dot, '@' or '?'; a tunnel domain does.
    /// </summary>
    internal static JsonObject? TryResolveBase64Json(string str, string scheme, out string remarks)
    {
        remarks = string.Empty;
        if (!str.StartsWith(scheme, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }
        var rest = str[scheme.Length..];
        var fragment = rest.IndexOf('#');
        if (fragment >= 0)
        {
            remarks = Utils.UrlDecode(rest[(fragment + 1)..]);
            rest = rest[..fragment];
        }
        rest = rest.TrimEx().TrimEnd('/');
        if (rest.IsNullOrEmpty() || rest.Contains('.') || rest.Contains('@') || rest.Contains('?'))
        {
            return null;
        }
        var json = Utils.Base64Decode(Utils.UrlDecode(rest));
        if (json.IsNullOrEmpty())
        {
            return null;
        }
        try
        {
            return JsonNode.Parse(json) as JsonObject;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// First string value among the given keys, searched on the object and
    /// on any nested object one level down (profile JSON forms nest the
    /// server fields under a settings object). Numbers and booleans are
    /// returned in their plain text form.
    /// </summary>
    internal static string JsonValue(JsonObject obj, params string[] keys)
    {
        foreach (var candidate in SelfAndNested(obj))
        {
            foreach (var key in keys)
            {
                if (candidate.TryGetPropertyValue(key, out var node) && node is JsonValue value)
                {
                    var text = value.TryGetValue<string>(out var str)
                        ? str
                        : value.ToJsonString().Trim('"');
                    if (text.IsNotEmpty())
                    {
                        return text.TrimEx();
                    }
                }
            }
        }
        return string.Empty;
    }

    /// <summary>
    /// First list value among the given keys: a JSON array of strings, or a
    /// comma-joined string.
    /// </summary>
    internal static string? JsonList(JsonObject obj, params string[] keys)
    {
        foreach (var candidate in SelfAndNested(obj))
        {
            foreach (var key in keys)
            {
                if (!candidate.TryGetPropertyValue(key, out var node) || node == null)
                {
                    continue;
                }
                if (node is JsonArray array)
                {
                    var entries = array
                        .Select(entry => entry?.GetValue<string>()?.TrimEx() ?? string.Empty)
                        .Where(entry => entry.IsNotEmpty())
                        .ToList();
                    if (entries.Count > 0)
                    {
                        return string.Join(",", entries);
                    }
                }
                else if (node is JsonValue)
                {
                    var normalized = NormalizeList(JsonValue(candidate, key));
                    if (normalized.IsNotEmpty())
                    {
                        return normalized;
                    }
                }
            }
        }
        return null;
    }

    private static IEnumerable<JsonObject> SelfAndNested(JsonObject obj)
    {
        yield return obj;
        foreach (var (_, node) in obj)
        {
            if (node is JsonObject nested)
            {
                yield return nested;
            }
        }
    }
}
