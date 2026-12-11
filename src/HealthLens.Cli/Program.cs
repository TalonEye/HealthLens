using HealthLens.Core;
using HealthLens.Core.Reporting;

// Headless scan: prints a text report; optional --html <path> writes an HTML report, --days N sets the look-back window.
var days = 7;
string? html = null;
for (int i = 0; i < args.Length; i++)
{
    if (args[i] == "--days" && i + 1 < args.Length && int.TryParse(args[++i], out var d)) days = Math.Clamp(d, 1, 90);
    else if (args[i] == "--html" && i + 1 < args.Length) html = args[++i];
    else if (args[i] is "-h" or "--help")
    {
        Console.WriteLine("HealthLens.Cli [--days N] [--html report.html]\nRead-only Windows health scan.");
        return 0;
    }
}

Console.OutputEncoding = System.Text.Encoding.UTF8;
var engine = new ScanEngine { LookBack = TimeSpan.FromDays(days) };
var progress = new Progress<ScanProgress>(p => Console.Error.WriteLine($"  [{p.Completed,2}/{p.Total}] {p.CurrentCheck}"));
var result = await engine.RunAsync(progress);

Console.WriteLine(ReportExporter.ToText(result));
if (html is not null)
{
    File.WriteAllText(html, ReportExporter.ToHtml(result));
    Console.WriteLine($"HTML report written to {Path.GetFullPath(html)}");
}
return 0;
