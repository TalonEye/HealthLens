using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using HealthLens.Core;
using HealthLens.Core.Monitoring;
using HealthLens.Core.Reporting;
using Microsoft.Win32;

namespace HealthLens.App;

public partial class MainWindow : Window
{
    private readonly MainViewModel _vm = new();
    private LiveMonitor? _monitor;
    private CancellationTokenSource? _cts;

    [System.Runtime.InteropServices.DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);

    public MainWindow()
    {
        InitializeComponent();
        DataContext = _vm;
        SourceInitialized += (_, _) =>
        {
            // Dark title bar to match the window (DWMWA_USE_IMMERSIVE_DARK_MODE). Cosmetic, affects only this window.
            var on = 1;
            DwmSetWindowAttribute(new System.Windows.Interop.WindowInteropHelper(this).Handle, 20, ref on, sizeof(int));
        };
        Loaded += async (_, _) =>
        {
            StartMonitor();
            await ScanAsync();
        };
        Closed += (_, _) =>
        {
            _cts?.Cancel();
            _monitor?.Dispose();
        };
    }

    private void StartMonitor()
    {
        try
        {
            _monitor = new LiveMonitor();
            _monitor.Sampled += s => Dispatcher.BeginInvoke(() => _vm.Apply(s));
            _monitor.EventRaised += e => Dispatcher.BeginInvoke(() => _vm.Add(e));
            _monitor.Start();
        }
        catch (Exception ex)
        {
            _vm.Status = $"Live monitor unavailable: {ex.Message}";
        }
    }

    private async Task ScanAsync()
    {
        if (_vm.IsScanning) return;
        _cts = new CancellationTokenSource();
        _vm.IsScanning = true;
        _vm.Progress = 0;
        _vm.Status = "Scanning…";
        try
        {
            var progress = new Progress<ScanProgress>(p =>
            {
                _vm.Progress = p.Total == 0 ? 0 : p.Completed * 100.0 / p.Total;
                _vm.Status = p.Completed == 0 ? "Starting scan…" : $"Checked {p.CurrentCheck} ({p.Completed}/{p.Total})";
            });
            var result = await new ScanEngine().RunAsync(progress, _cts.Token);
            _vm.Load(result);
            if (_vm.SeverityFilter == "All") ChipAll.IsChecked = true; else ChipProblems.IsChecked = true;
            _vm.Status = result.Count(Severity.Critical) + result.Count(Severity.Warning) == 0
                ? "Scan complete. No problems found."
                : $"Scan complete. {result.Count(Severity.Critical)} critical, {result.Count(Severity.Warning)} warnings.";
        }
        catch (OperationCanceledException) { _vm.Status = "Scan cancelled."; }
        catch (Exception ex) { _vm.Status = $"Scan failed: {ex.Message}"; }
        finally { _vm.IsScanning = false; }
    }

    private async void Scan_Click(object sender, RoutedEventArgs e) => await ScanAsync();

    private void Severity_Checked(object sender, RoutedEventArgs e)
    {
        if (sender is RadioButton { Tag: string tag }) _vm.SeverityFilter = tag;
    }

    private void Export_Click(object sender, RoutedEventArgs e)
    {
        if (_vm.Result is null) return;
        var dlg = new SaveFileDialog
        {
            Title = "Save HealthLens report",
            FileName = $"HealthLens-{Environment.MachineName}-{DateTime.Now:yyyyMMdd-HHmm}",
            Filter = "HTML report (*.html)|*.html|Text report (*.txt)|*.txt",
        };
        if (dlg.ShowDialog(this) != true) return;
        try
        {
            var content = dlg.FilterIndex == 2 ? ReportExporter.ToText(_vm.Result) : ReportExporter.ToHtml(_vm.Result);
            File.WriteAllText(dlg.FileName, content);
            _vm.Status = $"Report saved to {dlg.FileName}";
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"Couldn't save the report:\n{ex.Message}", "HealthLens", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void RestartAsAdmin_Click(object sender, RoutedEventArgs e)
    {
        var exe = Environment.ProcessPath;
        if (exe is null) return;
        try
        {
            Process.Start(new ProcessStartInfo(exe) { UseShellExecute = true, Verb = "runas" });
            Application.Current.Shutdown();
        }
        catch (System.ComponentModel.Win32Exception)
        {
            // User clicked "No" on the UAC prompt: keep running as-is.
        }
    }
}
