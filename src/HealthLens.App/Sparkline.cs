using System.Windows;
using System.Windows.Media;

namespace HealthLens.App;

/// <summary>Tiny area chart for 0–100 values, drawn to the control's actual size.</summary>
public sealed class Sparkline : FrameworkElement
{
    public static readonly DependencyProperty ValuesProperty = DependencyProperty.Register(
        nameof(Values), typeof(double[]), typeof(Sparkline), new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty StrokeProperty = DependencyProperty.Register(
        nameof(Stroke), typeof(Brush), typeof(Sparkline), new FrameworkPropertyMetadata(Brushes.CornflowerBlue, FrameworkPropertyMetadataOptions.AffectsRender));

    public double[]? Values { get => (double[]?)GetValue(ValuesProperty); set => SetValue(ValuesProperty, value); }
    public Brush Stroke { get => (Brush)GetValue(StrokeProperty); set => SetValue(StrokeProperty, value); }

    /// <summary>Number of samples the full width represents.</summary>
    public int Capacity { get; set; } = 60;

    /// <summary>Scale the chart to its own peak (at least 5) instead of 0–100, for small values like one process's CPU.</summary>
    public bool AutoScale { get; set; }

    protected override void OnRender(DrawingContext dc)
    {
        double w = ActualWidth, h = ActualHeight;
        if (w <= 0 || h <= 0) return;

        // Faint baseline so an idle chart still reads as a chart.
        var grid = new Pen(new SolidColorBrush(Color.FromArgb(40, 255, 255, 255)), 1);
        dc.DrawLine(grid, new Point(0, h - 0.5), new Point(w, h - 0.5));

        var v = Values;
        if (v is null || v.Length < 2) return;
        // Capacity 0 stretches whatever points there are across the full width (used for the score trend).
        double step = w / ((Capacity > 1 ? Capacity : v.Length) - 1);
        double x0 = w - (v.Length - 1) * step;
        double max = AutoScale ? Math.Max(5, Math.Ceiling(v.Max() / 5) * 5) : 100;
        Point P(int i) => new(x0 + i * step, h - Math.Clamp(v[i], 0, max) / max * (h - 2) - 1);

        var line = new StreamGeometry();
        using (var c = line.Open())
        {
            c.BeginFigure(P(0), false, false);
            for (int i = 1; i < v.Length; i++) c.LineTo(P(i), true, true);
        }
        line.Freeze();

        var area = new StreamGeometry();
        using (var c = area.Open())
        {
            c.BeginFigure(new Point(x0, h), true, true);
            for (int i = 0; i < v.Length; i++) c.LineTo(P(i), false, false);
            c.LineTo(new Point(w, h), false, false);
        }
        area.Freeze();

        var fill = Stroke.Clone();
        fill.Opacity = 0.2;
        fill.Freeze();
        dc.DrawGeometry(fill, null, area);
        dc.DrawGeometry(null, new Pen(Stroke, 1.5) { LineJoin = PenLineJoin.Round }, line);
    }
}
