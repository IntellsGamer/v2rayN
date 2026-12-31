namespace ServiceLib.Handler.Fmt;

/// <summary>
/// Bond share links. A bond outbound splits every connection over
/// several leg outbounds, written inline in the core config, and a
/// bond inbound on the server joins them again. There is no standard
/// bond share link, so this client reads and writes:
///
/// bond://?legs=&lt;leg&gt;;&lt;leg&gt;&amp;download=30,70&amp;upload=60,40&amp;count=1,1#name
///
/// Each leg is a percent-encoded share link of another profile, or
/// the remarks of an existing profile (resolved at config time, so
/// such a link only works where that profile exists). Legs are
/// separated by ';' because a leg link carries commas of its own.
/// download/upload are the per-leg percentages of each direction
/// and must each add up to 100 counting count; without them the
/// legs split evenly, which needs every count to be 1.
/// </summary>
public class BondFmt : ServerlessFmt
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
        var legs = SplitLegs(FirstQueryValue(query, "legs", "leg")
            .Replace(';', '\n'));
        if (legs.Count == 0)
        {
            return null;
        }

        ProfileItem item = new()
        {
            ConfigType = EConfigType.Bond,
            Remarks = RemarksOf(parsedUrl),
            Address = string.Empty,
            Port = 0,
        };
        item.SetProtocolExtra(item.GetProtocolExtra() with
        {
            BondLegs = string.Join("\n", legs),
            BondDownloadRatios = NormalizeRatios(
                FirstQueryValue(query, "download", "download_ratio", "download_ratios")),
            BondUploadRatios = NormalizeRatios(
                FirstQueryValue(query, "upload", "upload_ratio", "upload_ratios")),
            BondCounts = NormalizeRatios(
                FirstQueryValue(query, "count", "counts")),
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
        var legs = SplitLegs(protocolExtra.BondLegs);
        var dicQuery = new Dictionary<string, string>();
        if (legs.Count > 0)
        {
            // Legs are encoded individually so the ';' separators and
            // the commas of the ratio lists stay literal.
            dicQuery["legs"] = string.Join(";", legs.Select(Utils.UrlEncode));
        }
        // Ratio lists are digits and commas; they stay literal.
        if (NormalizeRatios(protocolExtra.BondDownloadRatios) is { } download)
        {
            dicQuery["download"] = download;
        }
        if (NormalizeRatios(protocolExtra.BondUploadRatios) is { } upload)
        {
            dicQuery["upload"] = upload;
        }
        if (NormalizeRatios(protocolExtra.BondCounts) is { } count)
        {
            dicQuery["count"] = count;
        }

        return BuildUri(EConfigType.Bond, string.Empty, dicQuery, item);
    }

    /// <summary>
    /// Legs as stored in a profile: one per line, trimmed, empties
    /// dropped. A leg is a share link (it contains "://") or the
    /// remarks of an existing profile.
    /// </summary>
    internal static List<string> SplitLegs(string? value)
    {
        if (value.IsNullOrEmpty())
        {
            return [];
        }
        return value.Split(['\n', '\r'])
            .Select(leg => leg.TrimEx())
            .Where(leg => leg.IsNotEmpty())
            .ToList();
    }

    internal static bool IsLinkLeg(string leg)
    {
        return leg.Contains("://");
    }

    /// <summary>
    /// A comma-joined list of whole numbers, or null when empty or
    /// any entry is not one.
    /// </summary>
    internal static List<int>? ParseNumbers(string? value)
    {
        var normalized = NormalizeList(value);
        if (normalized.IsNullOrEmpty())
        {
            return null;
        }
        var numbers = new List<int>();
        foreach (var entry in normalized.Split(','))
        {
            if (!int.TryParse(entry, out var number))
            {
                return null;
            }
            numbers.Add(number);
        }
        return numbers;
    }

    internal static string? NormalizeRatios(string? value)
    {
        var numbers = ParseNumbers(value);
        return numbers == null ? null : string.Join(",", numbers);
    }

    /// <summary>
    /// The per-leg counts, defaulting to one leg each. Null when the
    /// stored list does not match the legs or a count is out of the
    /// range the core accepts (1-255, at most 255 legs in total).
    /// </summary>
    internal static List<int>? EffectiveCounts(ProtocolExtraItem extra, int legCount)
    {
        if (extra.BondCounts.IsNullOrEmpty())
        {
            return Enumerable.Repeat(1, legCount).ToList();
        }
        var counts = ParseNumbers(extra.BondCounts);
        if (counts == null || counts.Count != legCount
            || counts.Any(count => count is < 1 or > 255)
            || counts.Sum() > 255)
        {
            return null;
        }
        return counts;
    }

    /// <summary>
    /// The per-leg ratios of one direction. A stored list must match
    /// the legs and add up to 100 counting each leg's count, as the
    /// core requires. Without a stored list the legs split evenly,
    /// which is only representable when every count is 1. Null when
    /// neither holds.
    /// </summary>
    internal static List<int>? EffectiveRatios(string? stored, List<int> counts)
    {
        if (stored.IsNotEmpty())
        {
            var ratios = ParseNumbers(stored);
            if (ratios == null || ratios.Count != counts.Count
                || ratios.Any(ratio => ratio is < 0 or > 100)
                || ratios.Zip(counts, (ratio, count) => ratio * count).Sum() != 100)
            {
                return null;
            }
            return ratios;
        }
        if (counts.Any(count => count != 1) || counts.Count == 0)
        {
            return null;
        }
        var each = 100 / counts.Count;
        var even = Enumerable.Repeat(each, counts.Count).ToList();
        for (var i = 0; i < 100 - each * counts.Count; i++)
        {
            even[i]++;
        }
        return even;
    }

    /// <summary>
    /// Whether a profile type can be a bond leg. A leg is a single
    /// plain outbound written inline, so endpoint types, group and
    /// custom profiles, a nested bond, and the types that expand to
    /// a companion outbound with a detour (ShadowTLS, DNSTT, and
    /// MasterDNS in tcp mode) cannot be legs.
    /// </summary>
    internal static bool IsLegType(ProfileItem leg)
    {
        if (!Global.SingboxSupportConfigType.Contains(leg.ConfigType))
        {
            return false;
        }
        return leg.ConfigType switch
        {
            EConfigType.WireGuard or EConfigType.MASQUE or EConfigType.WARP
                or EConfigType.AmneziaWG or EConfigType.OpenVPN
                or EConfigType.OpenConnect or EConfigType.IKEv2
                or EConfigType.SSTP or EConfigType.Tailscale
                or EConfigType.Bond or EConfigType.ShadowTLS
                or EConfigType.DNSTT => false,
            EConfigType.MasterDNS =>
                leg.GetProtocolExtra().MasterDnsMode != "tcp",
            _ => true,
        };
    }
}
