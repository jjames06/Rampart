// CODEMAP FILE: src/SiteCheck.App/ScrollBarNames.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.5
// Role: Names the arrow and page buttons inside every WPF scroll bar ("Line up", "Page down" and so on, the names Windows gives its own scroll bar buttons), so a screen reader does not meet them as just "button, unavailable".
// Called by: MainWindow's static constructor (one class handler for every ScrollBar in the app, including the text windows).
// Calls: WPF only.
// Invariants: Names only. It never changes what a button does, whether it is enabled, or the scroll bar's look. A part it does not recognise is left as it is.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;

namespace SiteCheck.App;

internal static class ScrollBarNames
{
    private static bool _registered;

    /// <summary>The name for each scroll bar command (by its command name), as Windows names its own scroll bar buttons.</summary>
    internal static readonly IReadOnlyDictionary<string, string> Names = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        [ScrollBar.LineUpCommand.Name] = "Line up",
        [ScrollBar.LineDownCommand.Name] = "Line down",
        [ScrollBar.PageUpCommand.Name] = "Page up",
        [ScrollBar.PageDownCommand.Name] = "Page down",
        [ScrollBar.LineLeftCommand.Name] = "Line left",
        [ScrollBar.LineRightCommand.Name] = "Line right",
        [ScrollBar.PageLeftCommand.Name] = "Page left",
        [ScrollBar.PageRightCommand.Name] = "Page right",
    };

    /// <summary>Names the parts of every scroll bar as it loads. Safe to call more than once.</summary>
    internal static void Register()
    {
        if (_registered) return;
        _registered = true;
        EventManager.RegisterClassHandler(typeof(ScrollBar), FrameworkElement.LoadedEvent,
            new RoutedEventHandler((sender, _) => { if (sender is ScrollBar bar) NameParts(bar); }));
    }

    /// <summary>Gives each unnamed arrow and page button in <paramref name="bar"/> its name; returns how many it named.</summary>
    internal static int NameParts(ScrollBar bar)
    {
        bar.ApplyTemplate();
        var named = 0;
        foreach (var button in RepeatButtons(bar))
        {
            if (button.Command is not RoutedCommand command || !Names.TryGetValue(command.Name, out var name)) continue;
            if (!string.IsNullOrEmpty(AutomationProperties.GetName(button))) continue;
            AutomationProperties.SetName(button, name);
            named++;
        }
        return named;
    }

    /// <summary>For a test message: every repeat button found and its command.</summary>
    internal static string Describe(ScrollBar bar) =>
        $"{VisualTreeHelper.GetChildrenCount(bar)} child(ren); " + string.Join("; ", RepeatButtons(bar).Select(b =>
            $"{b.Name} command {(b.Command as RoutedCommand)?.Name ?? b.Command?.GetType().Name ?? "none"} name \"{AutomationProperties.GetName(b)}\""));

    private static IEnumerable<RepeatButton> RepeatButtons(DependencyObject root)
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            if (child is RepeatButton r) yield return r;
            if (child is Track track)
            {
                // The page buttons belong to the Track; they are its children only once it has been laid out.
                if (track.DecreaseRepeatButton is { } down) yield return down;
                if (track.IncreaseRepeatButton is { } up) yield return up;
                continue;
            }
            foreach (var d in RepeatButtons(child)) yield return d;
        }
    }
}
