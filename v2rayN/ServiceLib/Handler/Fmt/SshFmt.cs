namespace ServiceLib.Handler.Fmt;

public class SshFmt : BaseFmt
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
            ConfigType = EConfigType.SSH,
            Remarks = parsedUrl.GetComponents(UriComponents.Fragment, UriFormat.Unescaped),
            Address = parsedUrl.IdnHost,
            // The ssh URI scheme defaults the port to 22. Uri.Port answers
            // -1 for an unregistered scheme carrying no port; an explicit ":0" stays 0.
            Port = parsedUrl.Port == -1 ? 22 : parsedUrl.Port,
        };
        // The password may be empty when a private key is set on the profile;
        // keys are not carried in share links.
        ParseUserInfo(parsedUrl, item);

        return item;
    }

    public static string? ToUri(ProfileItem? item)
    {
        if (item == null)
        {
            return null;
        }

        return ToUriEncodedUserInfo(EConfigType.SSH, item.Address, item.Port,
            BuildUserInfo(item), null, GetRemark(item));
    }
}
