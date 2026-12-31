namespace ServiceLib.Handler.Fmt;

/// <summary>
/// Call tunnel share links. The call outbound joins a video call on
/// a conferencing service (VK Calls, Yandex Telemost, Dion, WB
/// Stream, Bitrix24 or Blink) where the other side runs a call
/// inbound; proxy traffic travels inside the call. There is no
/// standard call share link, so this client reads and writes:
///
/// call://&lt;platform&gt;?join_link=&lt;call link&gt;&amp;mode=dc#name
///
/// mode is the carrier for wbstream and bitrix (dc or video) and
/// blink's own mode value; other platforms ignore it. cookies,
/// read_buffer, max_buffered_amount, memory_limit and
/// credentials_path may follow as query parameters. The join link
/// is the tunnel key, so a call link is a secret.
/// </summary>
public class CallFmt : ServerlessFmt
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
        var platform = NormalizePlatform(
            FirstQueryValue(query, "platform").NullIfEmpty() ?? HostOf(parsedUrl));
        var joinLink = FirstQueryValue(query, "join_link", "join", "link")
            .TrimEx().NullIfEmpty();
        if (platform.IsNullOrEmpty() || joinLink.IsNullOrEmpty())
        {
            return null;
        }

        ProfileItem item = new()
        {
            ConfigType = EConfigType.Call,
            Remarks = RemarksOf(parsedUrl),
            Address = string.Empty,
            Port = 0,
        };
        item.SetProtocolExtra(item.GetProtocolExtra() with
        {
            CallPlatform = platform,
            CallJoinLink = joinLink,
            CallMode = NormalizeMode(FirstQueryValue(query, "mode")),
            CallCookies = FirstQueryValue(query, "cookies", "cookie")
                .TrimEx().NullIfEmpty(),
            CallReadBuffer = ParseInt(FirstQueryValue(query, "read_buffer")),
            CallMaxBufferedAmount = ParseInt(
                FirstQueryValue(query, "max_buffered_amount")),
            CallMemoryLimit = ParseLong(FirstQueryValue(query, "memory_limit")),
            CallCredentialsPath = FirstQueryValue(query, "credentials_path")
                .TrimEx().NullIfEmpty(),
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
        AddQuery(dicQuery, "join_link", protocolExtra.CallJoinLink);
        AddQuery(dicQuery, "mode", NormalizeMode(protocolExtra.CallMode));
        AddQuery(dicQuery, "cookies", protocolExtra.CallCookies);
        AddQuery(dicQuery, "read_buffer", protocolExtra.CallReadBuffer?.ToString());
        AddQuery(dicQuery, "max_buffered_amount",
            protocolExtra.CallMaxBufferedAmount?.ToString());
        AddQuery(dicQuery, "memory_limit", protocolExtra.CallMemoryLimit?.ToString());
        AddQuery(dicQuery, "credentials_path", protocolExtra.CallCredentialsPath);

        return BuildUri(EConfigType.Call,
            NormalizePlatform(protocolExtra.CallPlatform) ?? string.Empty,
            dicQuery, item);
    }

    internal static string? NormalizePlatform(string? value)
    {
        var platform = value?.TrimEx().ToLowerInvariant().NullIfEmpty();
        return platform != null && Global.CallPlatforms.Contains(platform)
            ? platform
            : null;
    }

    internal static string? NormalizeMode(string? value)
    {
        return value?.TrimEx().ToLowerInvariant().NullIfEmpty();
    }

    /// <summary>
    /// Whether the mode fits the platform. wbstream and bitrix take
    /// dc or video and the core refuses anything else there; blink
    /// has modes of its own, and the remaining platforms ignore the
    /// field, so only the dc/video platforms are checked.
    /// </summary>
    internal static bool IsModeValid(string? platform, string? mode)
    {
        if (mode.IsNullOrEmpty())
        {
            return true;
        }
        return platform is not ("wbstream" or "bitrix")
            || Global.CallModes.Contains(mode);
    }

    /// <summary>
    /// The credentials file is a plain file name the core keeps a
    /// login in under its data folder; a path is refused by the core
    /// at load, because a config can come from a subscription.
    /// </summary>
    internal static bool IsCredentialsPathValid(string? value)
    {
        if (value.IsNullOrEmpty())
        {
            return true;
        }
        return !value.Contains('/')
            && !value.Contains('\\')
            && value is not ("." or "..");
    }

    /// <summary>
    /// Cookies as stored in a profile: the browser-exported JSON
    /// list ([{"name":…,"value":…}]) or a "name=value; name=value"
    /// header. Entries without a name are dropped.
    /// </summary>
    internal static List<(string Name, string Value)> ParseCookies(string? value)
    {
        var cookies = new List<(string, string)>();
        if (value.IsNullOrEmpty())
        {
            return cookies;
        }
        var text = value.TrimEx();
        if (text.StartsWith('[')
            && JsonUtils.ParseJson(text) is JsonArray array)
        {
            foreach (var entry in array.OfType<JsonObject>())
            {
                var name = entry["name"]?.GetValue<string>()?.TrimEx();
                if (name.IsNullOrEmpty())
                {
                    continue;
                }
                cookies.Add((name,
                    entry["value"]?.GetValue<string>() ?? string.Empty));
            }
            return cookies;
        }
        foreach (var part in text.Split(';'))
        {
            var pair = part.Split('=', 2);
            var name = pair[0].TrimEx();
            if (name.IsNullOrEmpty())
            {
                continue;
            }
            cookies.Add((name,
                pair.Length > 1 ? pair[1].TrimEx() : string.Empty));
        }
        return cookies;
    }

    private static int? ParseInt(string value)
    {
        return int.TryParse(value, out var number) ? number : null;
    }

    private static long? ParseLong(string value)
    {
        return long.TryParse(value, out var number) ? number : null;
    }
}
