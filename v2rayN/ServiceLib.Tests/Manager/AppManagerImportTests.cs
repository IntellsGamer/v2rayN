namespace ServiceLib.Tests.Manager;

public class AppManagerImportTests
{
    private static string CreateInstall(string root, string name, bool withConfig)
    {
        var guiConfigs = Path.Combine(root, name, "guiConfigs");
        Directory.CreateDirectory(guiConfigs);
        if (withConfig)
        {
            File.WriteAllText(Path.Combine(guiConfigs, Global.ConfigFileName), "{}");
            File.WriteAllText(Path.Combine(guiConfigs, "guiNDB.db"), "db");
        }
        return guiConfigs;
    }

    [Test]
    public async Task ImportConfig_FreshInstall_ShouldCopyFromNeighbor()
    {
        var root = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        try
        {
            var source = CreateInstall(root, "old", withConfig: true);
            var target = CreateInstall(root, "new", withConfig: false);

            var imported = AppManager.ImportConfigFromCandidates(target, [source]);

            await imported.Should().BeEqualTo(Path.GetFullPath(source));
            await File.Exists(Path.Combine(target, Global.ConfigFileName)).Should().BeTrue();
            await File.Exists(Path.Combine(target, "guiNDB.db")).Should().BeTrue();
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    [Test]
    public async Task ImportConfig_ExistingInstall_ShouldNotTouchAnything()
    {
        var root = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        try
        {
            var source = CreateInstall(root, "old", withConfig: true);
            var target = CreateInstall(root, "new", withConfig: true);
            File.WriteAllText(Path.Combine(target, "guiNDB.db"), "mine");

            var imported = AppManager.ImportConfigFromCandidates(target, [source]);

            await imported.Should().BeNull();
            await File.ReadAllText(Path.Combine(target, "guiNDB.db")).Should().BeEqualTo("mine");
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    [Test]
    public async Task GetCoreType_SingboxOnlyProtocol_ShouldNeverResolveToXray()
    {
        var profile = new ProfileItem { ConfigType = EConfigType.Snell, CoreType = ECoreType.Xray };

        await AppManager.Instance.GetCoreType(profile, EConfigType.Snell).Should().BeEqualTo(ECoreType.sing_box);
        await AppManager.Instance.GetCoreType(null, EConfigType.Mieru).Should().BeEqualTo(ECoreType.sing_box);
    }
}
