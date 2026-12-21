using DarwinZ.Core;
using DarwinZ.Core.Coordination;
using DarwinZ.Core.Hashing;
using DarwinZ.Core.Reporting;
using DarwinZ.Core.Verification;
using DarwinZ.Windows.Intake;
using DarwinZ.Windows.Security;
using DarwinZ.Windows.UI;
using DarwinZ.Windows.VirusTotal;

namespace DarwinZ.Windows;

internal static class Program
{
    [STAThread]
    private static void Main(string[] args)
    {
        using var ipc = new SingleInstanceIpc();
        if (!ipc.IsPrimaryInstance)
        {
            if (args.Length > 0)
            {
                ipc.TrySendPathsAsync(args).GetAwaiter().GetResult();
            }
            return;
        }

        ApplicationConfiguration.Initialize();

        var clock = new SystemClock();
        var hashEngine = new HashEngine(clock);
        var verifier = new ReferenceVerifier();
        var credentialStore = new DpapiCredentialStore();
        using var httpClient = VirusTotalClient.CreateDefaultHttpClient();
        var vtClient = new VirusTotalClient(httpClient, credentialStore, clock);
        var reportComposer = new ReportComposer();
        using var coordinator = new Coordinator(hashEngine, verifier, vtClient, credentialStore, clock);

        using var mainForm = new MainForm(coordinator, credentialStore, reportComposer, verifier);
        ipc.StartServer(paths =>
        {
            if (!mainForm.IsDisposed)
            {
                mainForm.BeginInvoke(() =>
                {
                    coordinator.EnqueueFiles(paths, true);
                    if (mainForm.WindowState == FormWindowState.Minimized)
                    {
                        mainForm.WindowState = FormWindowState.Normal;
                    }
                    mainForm.Activate();
                });
            }
        });

        if (args.Length > 0)
        {
            coordinator.EnqueueFiles(args, true);
        }

        Application.Run(mainForm);
    }
}
