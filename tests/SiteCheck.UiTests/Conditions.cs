// CODEMAP FILE: tests/SiteCheck.UiTests/Conditions.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.4
// Role: Test attributes for the two tests that need something only a throwaway CI runner may do: a hosts-file entry for a private test name, and switching Windows to a contrast theme.
// Called by: ConsentTests (private-address check), ContrastThemeUiTests and AxeScanTests (contrast theme).
// Calls: environment variables only.
// Invariants: On CI (CI=true) these tests never skip: a missing setting fails them instead, so a broken workflow cannot hide them. On a person's PC they skip with the reason.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.
namespace SiteCheck.UiTests;

internal static class Env
{
    public static bool OnCi => string.Equals(Environment.GetEnvironmentVariable("CI"), "true", StringComparison.OrdinalIgnoreCase);

    /// <summary>The test name the CI hosts file maps to private addresses only (ui-tests.yml).</summary>
    public static string? PrivateHost => Environment.GetEnvironmentVariable("RAMPART_UI_PRIVATE_HOST");

    /// <summary>Set to 1 only on a throwaway machine: lets the tests turn a Windows contrast theme on and off.</summary>
    public static bool ThemeChangeAllowed => Environment.GetEnvironmentVariable("RAMPART_UI_ALLOW_THEME_CHANGE") == "1";
}

/// <summary>A test that needs RAMPART_UI_PRIVATE_HOST. Skips on a person's PC; on CI it always runs.</summary>
public sealed class PrivateHostFactAttribute : FactAttribute
{
    public PrivateHostFactAttribute()
    {
        if (!Env.OnCi && string.IsNullOrWhiteSpace(Env.PrivateHost))
            Skip = "Needs a hosts-file entry that maps RAMPART_UI_PRIVATE_HOST to private addresses only. " +
                   "Only the CI runner does that; we never change the hosts file on a person's PC.";
    }
}

/// <summary>A test that switches Windows to a contrast theme. Skips on a person's PC; on CI it always runs.</summary>
public sealed class ThemeChangeFactAttribute : FactAttribute
{
    public ThemeChangeFactAttribute()
    {
        if (!Env.OnCi && !Env.ThemeChangeAllowed)
            Skip = "Turns a Windows contrast theme on and off. Runs only where RAMPART_UI_ALLOW_THEME_CHANGE=1 " +
                   "(the CI runner or a test VM), never on a person's own PC.";
    }
}
