// CODEMAP FILE: src/SiteCheck.App/ScrollBarNames.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.5
// Role: Names the arrow and page buttons inside every WPF scroll bar ("Line up", "Page down", "Column left" and so on, the names Windows gives its own scroll bar buttons in the Microsoft Active Accessibility scroll bar reference), so a screen reader does not meet them as just "button, unavailable".
// Called by: MainWindow (a class handler for every RepeatButton as it loads, and a walk of each window once its content is drawn: the main window and the text windows).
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
        [ScrollBar.LineLeftCommand.Name] = "Column left",
        [ScrollBar.LineRightCommand.Name] = "Column right",
        [ScrollBar.PageLeftCommand.Name] = "Page left",
        [ScrollBar.PageRightCommand.Name] = "Page right",
    };

    /// <summary>Names each scroll bar button as it loads. Safe to call more than once.</summary>
    internal static void Register()
    {
        if (_registered) return;
        _registered = true;
        EventManager.RegisterClassHandler(typeof(RepeatButton), FrameworkElement.LoadedEvent,
            new RoutedEventHandler((sender, _) => { if (sender is RepeatButton b) Name(b); }));
    }

    /// <summary>Names every unnamed scroll bar button under <paramref name="root"/>; returns how many it named.</summary>
    internal static int NameAll(DependencyObject root) => RepeatButtons(root).Count(Name);

    /// <summary>Gives one scroll bar button its name, if it has none. True when it named it.</summary>
    internal static bool Name(RepeatButton button)
    {
        if (button.Command is not RoutedCommand command || !Names.TryGetValue(command.Name, out var name)) return false;
        if (!string.IsNullOrEmpty(AutomationProperties.GetName(button))) return false;
        AutomationProperties.SetName(button, name);
        return true;
    }

    /// <summary>For a test message: every repeat button found, its command and its name.</summary>
    internal static string Describe(DependencyObject root) =>
        string.Join("; ", RepeatButtons(root).Select(b =>
            $"{b.Name} command {(b.Command as RoutedCommand)?.Name ?? b.Command?.GetType().Name ?? "none"} name \"{AutomationProperties.GetName(b)}\""));

    internal static IEnumerable<RepeatButton> RepeatButtons(DependencyObject root)
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            if (child is RepeatButton r) yield return r;
            foreach (var d in RepeatButtons(child)) yield return d;
        }
    }
}
