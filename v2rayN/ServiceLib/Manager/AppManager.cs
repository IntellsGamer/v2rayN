namespace ServiceLib.Manager;

public sealed class AppManager
{
    private static readonly Lazy<AppManager> _instance = new(() => new());
    public static AppManager Instance => _instance.Value;

    #region Property 

    private static Config CurrentConfig => ConfigState.Instance.Current;

    private int? _statePort;
    private int? _statePort2;
    public IWindowDialog WindowDialog { get; set; } = null!;

    public int StatePort
    {
        get
        {
            _statePort ??= Utils.GetFreePort(ConfigTextHandler.GetLocalPort(EInboundProtocol.api));
            return _statePort.Value;
        }
    }

    public int StatePort2
    {
        get
        {
            _statePort2 ??= Utils.GetFreePort(ConfigTextHandler.GetLocalPort(EInboundProtocol.api2));
            return _statePort2.Value + (CurrentConfig.TunModeItem.EnableTun ? 1 : 0);
        }
    }

    public string LinuxSudoPwd { get; set; }

    public bool ShowInTaskbar { get; set; }

    public ECoreType RunningCoreType { get; set; }

    public bool IsRunningCore(ECoreType type)
    {
        switch (type)
        {
            case ECoreType.Xray when RunningCoreType is ECoreType.Xray or ECoreType.v2fly or ECoreType.v2fly_v5:
            case ECoreType.sing_box when RunningCoreType is ECoreType.sing_box or ECoreType.mihomo:
                return true;

            default:
                return false;
        }
    }

    public Dictionary<ECoreType, string> LastCheckUpdateResults { get; set; } = new();

    public void SetLastCheckUpdateResult(ECoreType coreType, string result)
    {
        LastCheckUpdateResults[coreType] = result;
    }

    #endregion Property

    #region App

    public bool InitApp()
    {
        if (Utils.HasWritePermission() == false)
        {
            Environment.SetEnvironmentVariable(Global.LocalAppData, "1", EnvironmentVariableTarget.Process);
        }

        Logging.Setup();
        TryImportExistingConfig();
        if (ConfigTextHandler.Init() != true)
        {
            return false;
        }
        Thread.CurrentThread.CurrentUICulture = new(CurrentConfig.UiItem.CurrentLanguage);

        //Under Win10
        if (Utils.IsWindows() && Environment.OSVersion.Version.Major < 10)
        {
            Environment.SetEnvironmentVariable("DOTNET_EnableWriteXorExecute", "0", EnvironmentVariableTarget.User);
        }

        SQLiteHelper.Instance.CreateTable<SubItem>();
        SQLiteHelper.Instance.CreateTable<ProfileItem>();
        SQLiteHelper.Instance.CreateTable<ServerStatItem>();
        SQLiteHelper.Instance.CreateTable<RoutingItem>();
        SQLiteHelper.Instance.CreateTable<ProfileExItem>();
        SQLiteHelper.Instance.CreateTable<DNSItem>();
        SQLiteHelper.Instance.CreateTable<FullConfigTemplateItem>();
#pragma warning disable CS0618
        SQLiteHelper.Instance.CreateTable<ProfileGroupItem>();
#pragma warning restore CS0618
        return true;
    }

    /// <summary>
    /// First run in a fresh folder (for example a release extracted next to
    /// the old install instead of over it) starts with an empty config store
    /// and subscriptions appear lost. When this install has no config yet,
    /// import the guiConfigs folder of a neighboring existing install:
    /// parent/grandparent folders, sibling folders, and the per-user
    /// LocalAppData store. Existing files are never overwritten.
    /// </summary>
    private static void TryImportExistingConfig()
    {
        try
        {
            var targetDir = Utils.GetConfigPath();
            var candidates = new List<string>();
            var startupPath = Utils.StartupPath();
            var parent = Directory.GetParent(startupPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
            for (var level = parent; level != null && candidates.Count < 4; level = level.Parent)
            {
                candidates.Add(Path.Combine(level.FullName, "guiConfigs"));
                if (level == parent)
                {
                    foreach (var sibling in Directory.EnumerateDirectories(level.FullName))
                    {
                        candidates.Add(Path.Combine(sibling, "guiConfigs"));
                    }
                }
            }
            candidates.Add(Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "v2rayN", "guiConfigs"));
            candidates.Add(Path.Combine(Utils.GetBaseDirectory(), "guiConfigs"));

            var importedFrom = ImportConfigFromCandidates(targetDir, candidates);
            if (importedFrom != null)
            {
                Logging.SaveLog($"Imported existing config from {importedFrom}");
            }
        }
        catch (Exception ex)
        {
            Logging.SaveLog("TryImportExistingConfig", ex);
        }
    }

    public static string? ImportConfigFromCandidates(string targetDir, IEnumerable<string> candidates)
    {
        // Only a fresh install imports; an existing config is never touched.
        if (File.Exists(Path.Combine(targetDir, Global.ConfigFileName))
            && File.Exists(Path.Combine(targetDir, "guiNDB.db")))
        {
            return null;
        }

        var targetFull = Path.GetFullPath(targetDir);
        foreach (var candidate in candidates)
        {
            string candidateFull;
            try
            {
                candidateFull = Path.GetFullPath(candidate);
            }
            catch
            {
                continue;
            }
            if (string.Equals(candidateFull, targetFull, StringComparison.OrdinalIgnoreCase)
                || !File.Exists(Path.Combine(candidateFull, Global.ConfigFileName))
                || !File.Exists(Path.Combine(candidateFull, "guiNDB.db")))
            {
                continue;
            }

            Directory.CreateDirectory(targetDir);
            foreach (var sourceFile in Directory.EnumerateFiles(candidateFull, "*", SearchOption.AllDirectories))
            {
                var relative = Path.GetRelativePath(candidateFull, sourceFile);
                var destFile = Path.Combine(targetDir, relative);
                if (File.Exists(destFile))
                {
                    continue;
                }
                Directory.CreateDirectory(Path.GetDirectoryName(destFile)!);
                File.Copy(sourceFile, destFile);
            }
            return candidateFull;
        }
        return null;
    }

    public bool InitComponents()
    {
        Logging.SaveLog($"v2rayN start up | {Utils.GetRuntimeInfo()}");
        Logging.LoggingEnabled(CurrentConfig.GuiItem.EnableLog);

        //First determine the port value
        _ = StatePort;
        _ = StatePort2;

        Task.Run(async () => await ConfigDbHandler.MigrateSubItemTypes()).Wait();

        Task.Run(async () => await ConfigDbHandler.MigrateProfileExtra()).Wait();

        Task.Run(async () => await ConfigDbHandler.MigrateRoutingRuleFinal()).Wait();

        Task.Run(async () => await ConfigDbHandler.MigrateRoutingRuleConditions()).Wait();

        Task.Run(async () => await ConfigTextHandler.MigrateConfigText()).Wait();

        return true;
    }

    public bool Reset()
    {
        _statePort = null;
        _statePort2 = null;
        return true;
    }

    public async Task AppExitAsync(bool needShutdown)
    {
        try
        {
            Logging.SaveLog("AppExitAsync Begin");

            await SysProxyHandler.UpdateSysProxy(CurrentConfig, true);
            AppEvents.AppExitRequested.Publish();
            await Task.Delay(50); //Wait for AppExitRequested to be processed

            await ConfigTextHandler.SaveConfig();
            await ProfileExManager.Instance.SaveTo();
            await StatisticsManager.Instance.SaveTo();
            await CoreManager.Instance.CoreStop();
            StatisticsManager.Instance.Close();

            Logging.SaveLog("AppExitAsync End");
        }
        catch { }
        finally
        {
            if (needShutdown)
            {
                Shutdown(false);
            }
        }
    }

    public void Shutdown(bool byUser)
    {
        AppEvents.ShutdownRequested.Publish(byUser);
    }

    public async Task RebootAsAdmin()
    {
        ProcUtils.RebootAsAdmin();
        await AppManager.Instance.AppExitAsync(true);
    }

    #endregion App

    #region Core Type

    public List<string> GetShadowsocksSecurities(ProfileItem profileItem)
    {
        var coreType = GetCoreType(profileItem, EConfigType.Shadowsocks);
        switch (coreType)
        {
            case ECoreType.v2fly:
                return Global.SsSecurities;

            case ECoreType.Xray:
                return Global.SsSecuritiesInXray;

            case ECoreType.sing_box:
                return Global.SsSecuritiesInSingbox;
        }
        return Global.SsSecuritiesInSingbox;
    }

    public ECoreType GetCoreType(ProfileItem? profileItem, EConfigType eConfigType)
    {
        // Protocols only the sing-box core implements must never resolve to
        // Xray through a stale per-type default or profile value; that made
        // real-ping batches run them on the wrong core and report -1.
        if (Global.SingboxOnlyConfigType.Contains(eConfigType))
        {
            return ECoreType.sing_box;
        }

        if (profileItem?.CoreType != null)
        {
            return (ECoreType)profileItem.CoreType;
        }

        var item = CurrentConfig.CoreTypeItem?.FirstOrDefault(it => it.ConfigType == eConfigType);
        return item?.CoreType ?? ECoreType.Xray;
    }

    #endregion Core Type
}
