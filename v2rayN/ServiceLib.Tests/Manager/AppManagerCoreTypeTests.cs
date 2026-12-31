namespace ServiceLib.Tests.Manager;

public class AppManagerCoreTypeTests
{
    [Test]
    public async Task GetCoreType_SingboxOnlyProtocol_ShouldNeverResolveToXray()
    {
        var profile = new ProfileItem { ConfigType = EConfigType.Snell, CoreType = ECoreType.Xray };

        await AppManager.Instance.GetCoreType(profile, EConfigType.Snell).Should().BeEqualTo(ECoreType.sing_box);
        await AppManager.Instance.GetCoreType(null, EConfigType.Mieru).Should().BeEqualTo(ECoreType.sing_box);
    }
}
