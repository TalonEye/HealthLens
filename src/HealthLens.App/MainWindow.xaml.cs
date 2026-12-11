using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using HealthLens.Core;
using HealthLens.Core.History;
using HealthLens.Core.Monitoring;
using HealthLens.Core.Reporting;
using Microsoft.Win32;

namespace HealthLens.App;

public partial class MainWindow : Window
{
    private readonly MainViewModel _vm = new();
    private readonly ScanHistory _history = new();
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

            // Save this scan and compare it with the previous one (history is the app's own data, not a system setting).
            ScanComparison? cmp = null;
            IReadOnlyList<ScanRecord> records = Array.Empty<ScanRecord>();
            try
            {
                (cmp, records) = await Task.Run(() =>
                {
                    var previous = _history.Load().FirstOrDefault();
                    var saved = _history.Save(result);
                    return (ScanHistory.Compare(saved, previous), (IReadOnlyList<ScanRecord>)_history.Load());
                });
            }
            catch (Exception ex) { Debug.WriteLine($"History unavailable: {ex.Message}"); }

            var newKeys = cmp?.Previous is null ? null
                : cmp.New.Concat(cmp.Worse).Select(f => f.Key).ToHashSet();
            _vm.Load(result, newKeys);
            if (cmp is not null) _vm.SetHistory(records, cmp, result.WasElevated);
            if (_vm.SeverityFilter == "All") ChipAll.IsChecked = true; else ChipProblems.IsChecked = true;
            var status = result.Count(Severity.Critical) + result.Count(Severity.Warning) == 0
                ? "Scan complete. No problems found."
                : $"Scan complete. {result.Count(Severity.Critical)} critical, {result.Count(Severity.Warning)} warnings.";
            if (cmp?.Previous is not null) status += $"  {cmp.Summary}";
            _vm.Status = status;
        }
        catch (OperationCanceledException) { _vm.Status = "Scan cancelled."; }
        catch (Exception ex) { _vm.Status = $"Scan failed: {ex.Message}"; }
        finally { _vm.IsScanning = false; }
    }

    private async void Scan_Click(object sender, RoutedEventArgs e) => await ScanAsync();

    private int _inspectVersion;

    private async void Process_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        // Live re-sorting also raises SelectionChanged; only re-inspect when the selected process actually changes.
        if (_vm.SelectedProcess is null) { _vm.Detail = null; return; }
        if (_vm.Detail?.Model.Pid == _vm.SelectedProcess.Pid) return;
        await InspectSelectedAsync();
    }

    private async void RefreshDetail_Click(object sender, RoutedEventArgs e) => await InspectSelectedAsync();

    /// <summary>Reads the selected process's memory map, modules, threads and connections on a background thread.</summary>
    private async Task InspectSelectedAsync()
    {
        var row = _vm.SelectedProcess;
        if (row is null) return;
        var version = ++_inspectVersion;
        _vm.Detail = null;
        _vm.Inspecting = true;
        try
        {
            var conns = _vm.LatestConnections;
            var details = await Task.Run(() => ProcessInspector.Inspect(row.Pid, conns));
            if (version != _inspectVersion) return; // the user picked another process meanwhile
            _vm.Detail = new ProcessDetailVm(details, row, _vm.TotalRam);
            // Open at the top; the read-only text boxes inside can otherwise pull the panel down as they load.
            await Dispatcher.InvokeAsync(() => DetailScroll.ScrollToTop(), System.Windows.Threading.DispatcherPriority.Loaded);
        }
        catch (Exception ex)
        {
            if (version == _inspectVersion) _vm.Status = $"Couldn't read details for {row.Name}: {ex.Message}";
        }
        finally
        {
            if (version == _inspectVersion) _vm.Inspecting = false;
        }
    }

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
