namespace ServiceLib.Handler.Fmt;

public class SudokuFmt : BaseFmt
{
    public static ProfileItem? Resolve(string str, out string msg)
    {
        msg = ResUI.ConfigurationFormatIncorrect;

        var parsedUrl = Utils.TryUri(str);
        if (parsedUrl == null)
        {
            return null;
        }

        ProfileItem item = new()
        {
            ConfigType = EConfigType.Sudoku,
            Remarks = parsedUrl.GetComponents(UriComponents.Fragment, UriFormat.Unescaped),
            Address = parsedUrl.IdnHost,
            Port = parsedUrl.Port,
            // The key is the whole userinfo.
            Password = Utils.UrlDecode(parsedUrl.UserInfo),
        };

        var query = Utils.ParseQueryString(parsedUrl.Query);
        item.SetProtocolExtra(item.GetProtocolExtra() with
        {
            SudokuAeadMethod = FirstQueryValue(query, "aead-method", "aead_method").NullIfEmpty(),
            SudokuTableType = FirstQueryValue(query, "table-type", "table_type").NullIfEmpty(),
            SudokuPaddingMin = ParseIntOrNull(FirstQueryValue(query, "padding-min", "padding_min")),
            SudokuPaddingMax = ParseIntOrNull(FirstQueryValue(query, "padding-max", "padding_max")),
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
        AddQuery(dicQuery, "aead-method", protocolExtra.SudokuAeadMethod);
        AddQuery(dicQuery, "table-type", protocolExtra.SudokuTableType);
        if (protocolExtra.SudokuPaddingMin != null)
        {
            dicQuery.Add("padding-min", protocolExtra.SudokuPaddingMin.ToString());
        }
        if (protocolExtra.SudokuPaddingMax != null)
        {
            dicQuery.Add("padding-max", protocolExtra.SudokuPaddingMax.ToString());
        }

        return ToUriEncodedUserInfo(EConfigType.Sudoku, item.Address, item.Port,
            Utils.UrlEncode(item.Password), dicQuery, GetRemark(item));
    }

    private static int? ParseIntOrNull(string value)
    {
        return int.TryParse(value, out var result) ? result : null;
    }
}
