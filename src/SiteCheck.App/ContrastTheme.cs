// CODEMAP FILE: src/SiteCheck.App/ContrastTheme.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.5
// Role: Windows contrast themes (WCAG 2.2 SC 1.4.3, 1.4.11). Swaps every palette brush and effect in App.xaml for the user's own Windows system colours while a contrast theme is on, and puts the App.xaml values back when it is off. Follows the theme live.
// Called by: App.xaml.cs (startup, SystemParameters.StaticPropertyChanged, SystemEvents.UserPreferenceChanged). tests/SiteCheck.App.Tests links this file.
// Calls: System.Windows.SystemColors only.
// Invariants: Normal mode keeps the exact App.xaml values (the first Apply snapshots them). Every brush and effect key in App.xaml has a role here (ContrastThemeTests). XAML reads these keys with DynamicResource so the swap reaches what is already on screen.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.
using System.Windows;
using System.Windows.Media;

namespace SiteCheck.App;

/// <summary>
/// Windows contrast themes. Microsoft's guidance for contrast themes (learn.microsoft.com,
/// "Contrast themes", updated August 29, 2026): use the system colours in their documented pairs,
/// never hard-coded colours. Window with WindowText for backgrounds, text and borders, HotTrack
/// (Hotlight) only for links, GrayText only for disabled UI, Highlight with HighlightText for UI that
/// is hovered, pressed or selected, ButtonFace with ButtonText for buttons.
/// </summary>
internal static class ContrastTheme
{
    /// <summary>Which system colour pair a palette key takes in a contrast theme.</summary>
    internal enum Role { Window, WindowText, ButtonFace, ButtonText, Highlight, HighlightText, GrayText, HotTrack, NoEffect }

    /// <summary>Every palette brush and effect key in App.xaml and its contrast-theme role.</summary>
    internal static readonly IReadOnlyDictionary<string, Role> Roles = new Dictionary<string, Role>(StringComparer.Ordinal)
    {
        // Backgrounds: pages, cards, the footer, the hostname box and the tick boxes.
        ["NavyBrush"] = Role.Window,
        ["Navy900Brush"] = Role.Window,
        ["CardBrush"] = Role.Window,
        ["FieldBackBrush"] = Role.Window,
        ["ChoiceBackBrush"] = Role.Window,
        ["DisabledFillBrush"] = Role.Window,
        // Text, headings, borders, the focus ring and decoration that cannot be pressed.
        ["TextBrush"] = Role.WindowText,
        ["MutedBrush"] = Role.WindowText,
        ["TealSoftBrush"] = Role.WindowText,
        ["TealBrush"] = Role.WindowText,
        ["LineBrush"] = Role.WindowText,
        ["AmberBrush"] = Role.WindowText,
        ["RailPresent"] = Role.WindowText,
        ["RailAttention"] = Role.WindowText,
        ["RailIncomplete"] = Role.WindowText,
        ["StatePresentBrush"] = Role.WindowText,
        ["StateAttentionBrush"] = Role.WindowText,
        ["StateIncompleteBrush"] = Role.WindowText,
        ["FieldLineBrush"] = Role.WindowText,
        // Microsoft: placeholder text uses WindowText; GrayText is only for disabled UI.
        ["PlaceholderBrush"] = Role.WindowText,
        ["ChoiceLineBrush"] = Role.WindowText,
        ["ChoiceMarkBrush"] = Role.WindowText,
        ["ExpanderArrowBrush"] = Role.WindowText,
        ["FocusRingBrush"] = Role.WindowText,
        // Buttons.
        ["PrimaryBackBrush"] = Role.ButtonFace,
        ["GhostBackBrush"] = Role.ButtonFace,
        ["PrimaryTextBrush"] = Role.ButtonText,
        ["GhostTextBrush"] = Role.ButtonText,
        ["GhostLineBrush"] = Role.ButtonText,
        ["PrimaryLineBrush"] = Role.ButtonText,
        // Hovered, pressed, selected (ticked) and the hostname box while typing.
        ["PrimaryHoverBrush"] = Role.Highlight,
        ["PrimaryPressedBrush"] = Role.Highlight,
        ["GhostHoverBackBrush"] = Role.Highlight,
        ["GhostHoverLineBrush"] = Role.Highlight,
        ["FieldFocusLineBrush"] = Role.Highlight,
        ["ChoiceCheckedBackBrush"] = Role.Highlight,
        ["PrimaryHoverTextBrush"] = Role.HighlightText,
        ["GhostHoverTextBrush"] = Role.HighlightText,
        ["ChoiceGlyphBrush"] = Role.HighlightText,
        // Progress (Microsoft: Highlight is for UI that is "in progress"; WinUI's ProgressBar HighContrast
        // dictionary uses Highlight on a Window track with a 1 px WindowText border).
        ["ProgressFillBrush"] = Role.Highlight,
        ["ProgressTrackBrush"] = Role.Window,
        ["ProgressLineBrush"] = Role.WindowText,
        // Disabled.
        ["DisabledLineBrush"] = Role.GrayText,
        ["PrimaryDisabledTextBrush"] = Role.GrayText,
        ["GhostDisabledTextBrush"] = Role.GrayText,
        // Links only.
        ["LinkBrush"] = Role.HotTrack,
        ["LinkHoverBrush"] = Role.HotTrack,
        // Glows and shadows add nothing in a contrast theme and blur the edges, so they are removed.
        ["CardShadow"] = Role.NoEffect,
        ["SoftGlow"] = Role.NoEffect,
        ["LogoGlow"] = Role.NoEffect,
        ["AccentGlow"] = Role.NoEffect,
    };

    // The App.xaml values, taken on the first Apply, so normal mode is put back exactly.
    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<ResourceDictionary, Dictionary<string, object?>> Snapshots = new();

    /// <summary>The live system brush for a role (null for <see cref="Role.NoEffect"/>).</summary>
    internal static Brush? SystemBrush(Role role) => role switch
    {
        Role.Window => SystemColors.WindowBrush,
        Role.WindowText => SystemColors.WindowTextBrush,
        Role.ButtonFace => SystemColors.ControlBrush,
        Role.ButtonText => SystemColors.ControlTextBrush,
        Role.Highlight => SystemColors.HighlightBrush,
        Role.HighlightText => SystemColors.HighlightTextBrush,
        Role.GrayText => SystemColors.GrayTextBrush,
        Role.HotTrack => SystemColors.HotTrackBrush,
        _ => null,
    };

    /// <summary>
    /// Puts the contrast-theme brushes into <paramref name="resources"/> when
    /// <paramref name="highContrast"/> is true, and the App.xaml values back when it is false.
    /// Called again after every theme or colour change, so switching between contrast themes
    /// (for example Aquatic to Desert) picks up the new colours.
    /// </summary>
    internal static void Apply(ResourceDictionary resources, bool highContrast)
    {
        var snapshot = Snapshots.GetValue(resources, r =>
        {
            var taken = new Dictionary<string, object?>(StringComparer.Ordinal);
            foreach (var key in Roles.Keys)
            {
                if (r.Contains(key)) taken[key] = r[key];
            }
            return taken;
        });
        foreach (var (key, role) in Roles)
        {
            if (!snapshot.TryGetValue(key, out var normal)) continue;
            resources[key] = highContrast ? SystemBrush(role) : normal;
        }
    }
}
