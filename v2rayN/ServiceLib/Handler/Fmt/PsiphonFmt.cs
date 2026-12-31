namespace ServiceLib.Handler.Fmt;

/// <summary>
/// Psiphon share links. Psiphon has no server of the user's own; the
/// host part carries the egress region, or "auto" when Psiphon picks
/// the exit country itself:
/// psiphon://auto#name
/// psiphon://DE?protocol_mode=cdn#name
/// Optional parameters: egress_region (also region/country, overrides
/// the host), protocol_mode (auto/direct/cdn/inproxy), sponsor_id,
/// propagation_channel_id and config (a base64 Psiphon config).
/// </summary>
public class PsiphonFmt : ServerlessFmt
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
        var host = HostOf(parsedUrl);
        var region = FirstQueryValue(query, "egress_region", "region", "country")
            .NullIfEmpty() ?? NormalizeRegion(host);

        ProfileItem item = new()
        {
            ConfigType = EConfigType.Psiphon,
            Remarks = RemarksOf(parsedUrl),
            Address = string.Empty,
            Port = 0,
        };
        item.SetProtocolExtra(item.GetProtocolExtra() with
        {
            PsiphonEgressRegion = NormalizeRegion(region),
            PsiphonProtocolMode = NormalizeProtocolMode(
                FirstQueryValue(query, "protocol_mode", "protocol")),
            PsiphonSponsorId = GetQueryValue(query, "sponsor_id").NullIfEmpty(),
            PsiphonPropagationChannelId = GetQueryValue(query, "propagation_channel_id").NullIfEmpty(),
            PsiphonConfig = GetQueryValue(query, "config").NullIfEmpty(),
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
        var protocolMode = NormalizeProtocolMode(protocolExtra.PsiphonProtocolMode);
        if (protocolMode.IsNotEmpty() && protocolMode != "auto")
        {
            dicQuery["protocol_mode"] = protocolMode;
        }
        AddQuery(dicQuery, "sponsor_id", protocolExtra.PsiphonSponsorId);
        AddQuery(dicQuery, "propagation_channel_id", protocolExtra.PsiphonPropagationChannelId);
        AddQuery(dicQuery, "config", protocolExtra.PsiphonConfig);

        var authority = NormalizeRegion(protocolExtra.PsiphonEgressRegion) ?? "auto";
        return BuildUri(EConfigType.Psiphon, authority, dicQuery, item);
    }

    /// <summary>
    /// A two-letter egress region in upper case, or null for "auto",
    /// empty and anything that is not a region code.
    /// </summary>
    internal static string? NormalizeRegion(string? value)
    {
        var region = value?.TrimEx().ToUpperInvariant();
        return region is { Length: 2 } && region.All(char.IsAsciiLetter)
            ? region
            : null;
    }

    internal static string? NormalizeProtocolMode(string? value)
    {
        var mode = value?.TrimEx().ToLowerInvariant();
        return mode.IsNotEmpty() && Global.PsiphonProtocolModes.Contains(mode)
            ? mode
            : null;
    }
}
