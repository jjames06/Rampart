// CODEMAP FILE: src/SiteCheck.Desktop/ContrastPalette.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.6
// Role: High contrast for the Avalonia copy (the macOS testing copies and the same app on Windows; Avalonia 12.2.2 never reports high contrast on Linux, so this never turns on in the Linux copy). When the platform reports a high contrast preference (PlatformColorValues.ContrastPreference), every palette brush in App.axaml is swapped for a system colour role, the same roles as the Windows app (ContrastTheme.cs); the App.axaml values come back when it is off.
// Called by: App.axaml.cs (startup and IPlatformSettings.ColorValuesChanged). Tests: tests/SiteCheck.Tests/AvaloniaContrastTests.cs.
// Calls: user32 GetSysColor on Windows only.
// Invariants: Normal mode keeps the exact App.xaml values (the first Apply snapshots them). Avalonia exposes no system colours, so off Windows a fixed black, white, yellow and cyan palette is used (every text pair 7:1 or more, disabled 4.5:1 or more).
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.
using System.Runtime.InteropServices;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Media.Immutable;

namespace SiteCheck.Desktop;

/// <summary>The eight system colour roles a contrast theme uses (Microsoft "Contrast themes", August 29, 2026).</summary>
public sealed record SystemPalette(
    Color Window, Color WindowText, Color ButtonFace, Color ButtonText,
    Color Highlight, Color HighlightText, Color GrayText, Color Hotlight)
{
    /// <summary>
    /// Used when the platform has no system colours to read (Linux, macOS): white on black, a yellow
    /// selection with black text, cyan links and a grey that is still 4.5:1 for disabled text.
    /// </summary>
    public static readonly SystemPalette Fallback = new(
        Window: Color.Parse("#000000"), WindowText: Color.Parse("#FFFFFF"),
        ButtonFace: Color.Parse("#000000"), ButtonText: Color.Parse("#FFFFFF"),
        Highlight: Color.Parse("#FFFF00"), HighlightText: Color.Parse("#000000"),
        GrayText: Color.Parse("#A6A6A6"), Hotlight: Color.Parse("#00FFFF"));

    [DllImport("user32.dll")]
    private static extern uint GetSysColor(int index);

    private static Color FromColorRef(uint c) => Color.FromRgb((byte)(c & 0xFF), (byte)((c >> 8) & 0xFF), (byte)((c >> 16) & 0xFF));

    /// <summary>The user's own contrast-theme colours on Windows; <see cref="Fallback"/> elsewhere or on error.</summary>
    public static SystemPalette Current()
    {
        if (!OperatingSystem.IsWindows()) return Fallback;
        try
        {
            // COLOR_WINDOW 5, COLOR_WINDOWTEXT 8, COLOR_BTNFACE 15, COLOR_BTNTEXT 18, COLOR_HIGHLIGHT 13,
            // COLOR_HIGHLIGHTTEXT 14, COLOR_GRAYTEXT 17, COLOR_HOTLIGHT 26.
            return new SystemPalette(
                FromColorRef(GetSysColor(5)), FromColorRef(GetSysColor(8)),
                FromColorRef(GetSysColor(15)), FromColorRef(GetSysColor(18)),
                FromColorRef(GetSysColor(13)), FromColorRef(GetSysColor(14)),
                FromColorRef(GetSysColor(17)), FromColorRef(GetSysColor(26)));
        }
        catch (Exception)
        {
            return Fallback;
        }
    }
}

/// <summary>Swaps the App.axaml palette for system colours while high contrast is on.</summary>
public static class ContrastPalette
{
    public enum Role { Window, WindowText, ButtonFace, ButtonText, Highlight, HighlightText, GrayText, Hotlight }

    /// <summary>Every palette brush key in App.axaml and its role (the same choices as the Windows app).</summary>
    public static readonly IReadOnlyDictionary<string, Role> Roles = new Dictionary<string, Role>(StringComparer.Ordinal)
    {
        ["NavyBrush"] = Role.Window,
        ["Navy900Brush"] = Role.Window,
        ["CardBrush"] = Role.Window,
        ["DisabledFillBrush"] = Role.Window,
        ["TextBrush"] = Role.WindowText,
        ["MutedBrush"] = Role.WindowText,
        ["TealSoftBrush"] = Role.WindowText,
        ["TealBrush"] = Role.WindowText,
        ["LineBrush"] = Role.WindowText,
        ["AmberBrush"] = Role.WindowText,
        ["StatePresentBrush"] = Role.WindowText,
        ["StateAttentionBrush"] = Role.WindowText,
        ["StateIncompleteBrush"] = Role.WindowText,
        ["FieldLineBrush"] = Role.WindowText,
        ["FocusRingBrush"] = Role.WindowText,
        ["TextControlPlaceholderForeground"] = Role.WindowText,
        ["TextControlPlaceholderForegroundPointerOver"] = Role.WindowText,
        ["TextControlPlaceholderForegroundFocused"] = Role.WindowText,
        ["PrimaryBackBrush"] = Role.ButtonFace,
        ["GhostBackBrush"] = Role.ButtonFace,
        ["PrimaryTextBrush"] = Role.ButtonText,
        ["GhostTextBrush"] = Role.ButtonText,
        ["GhostLineBrush"] = Role.ButtonText,
        ["PrimaryLineBrush"] = Role.ButtonText,
        // Hovered and pressed buttons: Highlight with HighlightText, as in the Windows app (ContrastTheme).
        ["PrimaryHoverBrush"] = Role.Highlight,
        ["PrimaryPressedBrush"] = Role.Highlight,
        ["PrimaryHoverTextBrush"] = Role.HighlightText,
        ["GhostHoverBackBrush"] = Role.Highlight,
        ["GhostHoverLineBrush"] = Role.Highlight,
        ["GhostHoverTextBrush"] = Role.HighlightText,
        // Progress: Highlight is for UI "in progress" (Microsoft "Contrast themes"); WinUI's ProgressBar
        // HighContrast dictionary uses Highlight on a Window track with a WindowText border.
        ["ProgressFillBrush"] = Role.Highlight,
        ["ProgressTrackBrush"] = Role.Window,
        ["ProgressLineBrush"] = Role.WindowText,
        ["DisabledLineBrush"] = Role.GrayText,
        ["PrimaryDisabledTextBrush"] = Role.GrayText,
        ["GhostDisabledTextBrush"] = Role.GrayText,
    };

    /// <summary>
    /// Fluent theme keys for the parts the app does not style itself (hover and pressed buttons, the
    /// tick boxes, the scope choices, the Details headers and open panels, the hostname box). In normal mode they are
    /// not set, so the Fluent dark theme draws them as before; in high contrast they get system roles.
    /// </summary>
    public static readonly IReadOnlyDictionary<string, Role> FluentRoles = BuildFluentRoles();

    private static Dictionary<string, Role> BuildFluentRoles()
    {
        var r = new Dictionary<string, Role>(StringComparer.Ordinal);
        void Set(Role role, params string[] keys) { foreach (var k in keys) r[k] = role; }
        string[] States(string key) => new[] { key, key + "PointerOver", key + "Pressed" };
        Set(Role.Highlight, "ButtonBackgroundPointerOver", "ButtonBackgroundPressed", "ButtonBorderBrushPointerOver", "ButtonBorderBrushPressed");
        Set(Role.HighlightText, "ButtonForegroundPointerOver", "ButtonForegroundPressed");
        Set(Role.Window, "ButtonBackgroundDisabled");
        Set(Role.GrayText, "ButtonForegroundDisabled", "ButtonBorderBrushDisabled");
        Set(Role.Window, States("CheckBoxCheckBackgroundFillUnchecked"));
        Set(Role.WindowText, States("CheckBoxCheckBackgroundStrokeUnchecked"));
        Set(Role.Highlight, States("CheckBoxCheckBackgroundFillChecked"));
        Set(Role.Highlight, "CheckBoxCheckBackgroundStrokeCheckedPointerOver", "CheckBoxCheckBackgroundStrokeCheckedPressed");
        Set(Role.HighlightText, States("CheckBoxCheckGlyphForegroundChecked"));
        Set(Role.WindowText, States("CheckBoxForegroundUnchecked"));
        Set(Role.WindowText, States("CheckBoxForegroundChecked"));
        Set(Role.Window, "CheckBoxCheckBackgroundFillUncheckedDisabled", "CheckBoxCheckGlyphForegroundCheckedDisabled");
        Set(Role.GrayText, "CheckBoxCheckBackgroundStrokeUncheckedDisabled", "CheckBoxCheckBackgroundFillCheckedDisabled", "CheckBoxForegroundUncheckedDisabled", "CheckBoxForegroundCheckedDisabled");
        Set(Role.WindowText, States("RadioButtonOuterEllipseStroke"));
        Set(Role.Window, States("RadioButtonOuterEllipseFill"));
        Set(Role.Highlight, States("RadioButtonOuterEllipseCheckedStroke"));
        Set(Role.Highlight, States("RadioButtonOuterEllipseCheckedFill"));
        Set(Role.HighlightText, States("RadioButtonCheckGlyphFill"));
        Set(Role.HighlightText, States("RadioButtonCheckGlyphStroke"));
        Set(Role.WindowText, States("RadioButtonForeground"));
        Set(Role.GrayText, "RadioButtonForegroundDisabled", "RadioButtonOuterEllipseStrokeDisabled", "RadioButtonOuterEllipseCheckedFillDisabled");
        Set(Role.Window, "ExpanderHeaderBackground");
        Set(Role.Highlight, "ExpanderHeaderBackgroundPointerOver", "ExpanderHeaderBackgroundPressed");
        Set(Role.WindowText, "ExpanderHeaderForeground");
        Set(Role.HighlightText, "ExpanderHeaderForegroundPointerOver", "ExpanderHeaderForegroundPressed");
        Set(Role.WindowText, States("ExpanderHeaderBorderBrush"));
        Set(Role.GrayText, "ExpanderHeaderForegroundDisabled", "ExpanderHeaderBorderBrushDisabled");
        // The open panel under a Details, When to do this or How to fix this header. Left to Fluent, it kept the dark
        // theme's #2B2B2B fill, so Desert's dark text on it was 1.30:1 (fixed in 1.9.5).
        Set(Role.Window, "ExpanderContentBackground");
        Set(Role.WindowText, "ExpanderContentBorderBrush");
        Set(Role.Window, "TextControlBackground", "TextControlBackgroundPointerOver", "TextControlBackgroundFocused", "TextControlBackgroundDisabled");
        Set(Role.WindowText, "TextControlForeground", "TextControlForegroundPointerOver", "TextControlForegroundFocused", "TextControlBorderBrush", "TextControlBorderBrushPointerOver");
        Set(Role.Highlight, "TextControlBorderBrushFocused");
        Set(Role.GrayText, "TextControlForegroundDisabled", "TextControlBorderBrushDisabled");
        return r;
    }

    private static readonly object Absent = new();

    /// <summary>
    /// The Fluent theme's opacity for the hostname box's example text. Not set in normal mode (the theme's 0.5);
    /// 1 in high contrast. It is a theme resource because the template's own value wins over any style.
    /// </summary>
    public const string PlaceholderOpacityKey = "TextControlPlaceholderOpacity";

    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<IResourceDictionary, Dictionary<string, object?>> Snapshots = new();

    public static Color ColorFor(Role role, SystemPalette p) => role switch
    {
        Role.Window => p.Window,
        Role.WindowText => p.WindowText,
        Role.ButtonFace => p.ButtonFace,
        Role.ButtonText => p.ButtonText,
        Role.Highlight => p.Highlight,
        Role.HighlightText => p.HighlightText,
        Role.GrayText => p.GrayText,
        _ => p.Hotlight,
    };

    /// <summary>
    /// Puts the high contrast brushes from <paramref name="palette"/> into <paramref name="resources"/>
    /// when <paramref name="highContrast"/> is true, and the App.axaml values back when it is false.
    /// </summary>
    public static void Apply(IResourceDictionary resources, bool highContrast, SystemPalette palette)
    {
        var snapshot = Snapshots.GetValue(resources, r =>
        {
            var taken = new Dictionary<string, object?>(StringComparer.Ordinal);
            foreach (var key in Roles.Keys.Concat(FluentRoles.Keys).Append(PlaceholderOpacityKey))
            {
                taken[key] = r.TryGetValue(key, out var v) ? v : Absent;
            }
            return taken;
        });
        var opacity = snapshot[PlaceholderOpacityKey];
        if (highContrast) resources[PlaceholderOpacityKey] = 1.0;
        else if (opacity == Absent) resources.Remove(PlaceholderOpacityKey);
        else resources[PlaceholderOpacityKey] = opacity;
        foreach (var (key, role) in Roles.Concat(FluentRoles))
        {
            var normal = snapshot[key];
            if (highContrast)
            {
                // An app key App.axaml does not define is a mistake caught by the tests, not set here.
                if (normal == Absent && Roles.ContainsKey(key)) continue;
                resources[key] = new ImmutableSolidColorBrush(ColorFor(role, palette));
            }
            else if (normal == Absent)
            {
                resources.Remove(key);
            }
            else
            {
                resources[key] = normal;
            }
        }
    }
}
