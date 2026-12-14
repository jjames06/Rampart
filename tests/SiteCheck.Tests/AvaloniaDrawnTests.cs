// CODEMAP FILE: tests/SiteCheck.Tests/AvaloniaDrawnTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.4
// Role: Runs the real Avalonia App (App.axaml styles and resources, the Fluent theme) on Avalonia's headless platform and reads what controls actually end up with after their templates are applied, for example the opacity of the hostname box's example text, in normal mode and with high contrast simulated through ContrastPalette.Apply.
// Called by: dotnet test (Windows and Linux).
// Calls: Avalonia.Headless, SiteCheck.Desktop.App, ContrastPalette.
// Invariants: No network. Never changes the PC theme. A style that targets a template part can lose to the value the template itself sets, so only these checks, not the source-text checks in AvaloniaContrastTests, prove what is drawn.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Media;
using Avalonia.Threading;
using Avalonia.VisualTree;
using SiteCheck.Desktop;

namespace SiteCheck.Tests;

/// <summary>The real App on the headless platform (no window appears).</summary>
public static class AvaloniaHeadlessEntry
{
    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<App>().UseHeadless(new AvaloniaHeadlessPlatformOptions());
}

/// <summary>One headless Avalonia session (one UI thread) for every test that builds Avalonia objects.</summary>
public static class AvaloniaHeadless
{
    private static readonly Lazy<HeadlessUnitTestSession> Session = new(() => HeadlessUnitTestSession.StartNew(typeof(AvaloniaHeadlessEntry)));

    public static void Run(Action action) => Session.Value.Dispatch(action, CancellationToken.None).GetAwaiter().GetResult();
}

[CollectionDefinition("avalonia", DisableParallelization = true)]
public class AvaloniaCollection { }

[Collection("avalonia")]
public class AvaloniaDrawnTests
{
    private static void Run(Action action) => AvaloniaHeadless.Run(action);

    private static readonly SystemPalette Desert = new(
        Window: Color.Parse("#FFFAEF"), WindowText: Color.Parse("#3D3D3D"),
        ButtonFace: Color.Parse("#FFFAEF"), ButtonText: Color.Parse("#202020"),
        Highlight: Color.Parse("#903909"), HighlightText: Color.Parse("#FFF5E3"),
        GrayText: Color.Parse("#676767"), Hotlight: Color.Parse("#1C5E75"));

    [Fact]
    public void The_example_text_is_drawn_at_full_strength_in_high_contrast_and_as_before_in_normal_mode()
    {
        Run(() =>
        {
            var res = Application.Current!.Resources;
            var box = new TextBox { PlaceholderText = "www.example.com" };
            var window = new Window { Width = 600, Height = 200, Content = box };
            window.Show();
            try
            {
                Dispatcher.UIThread.RunJobs();
                var ph = box.GetVisualDescendants().OfType<Control>().FirstOrDefault(c => c.Name == "PART_Placeholder");
                Assert.True(ph is not null, "PART_Placeholder not found in the TextBox template");
                Assert.Equal(0.5, ph!.Opacity, 3);

                ContrastPalette.Apply(res, highContrast: true, Desert);
                Dispatcher.UIThread.RunJobs();
                // WindowText at 50 percent on Window was about 2.6:1 in Desert; at full strength it is 10.4:1.
                Assert.Equal(1.0, ph.Opacity, 3);

                ContrastPalette.Apply(res, highContrast: false, Desert);
                Dispatcher.UIThread.RunJobs();
                Assert.Equal(0.5, ph.Opacity, 3);
            }
            finally
            {
                ContrastPalette.Apply(res, highContrast: false, Desert);
                window.Close();
            }
        });
    }
}
