// CODEMAP FILE: tests/SiteCheck.Tests/ConsentWordingLockTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.5
// Role: Locks the visible permission box wording in the Windows (WPF) and Avalonia layout files to the published 1.9.3 text, so a release that changes when the boxes are asked cannot quietly change what they say.
// Called by: dotnet test.
// Calls: Reads src/SiteCheck.App/MainWindow.xaml and src/SiteCheck.Desktop/MainWindow.axaml. MAUI binds LawfulUse, locked in ConsentFlowTests.
// Invariants: Legal wording. Change it only on purpose, with review, and update the expected text here in the same change. The Avalonia second box has been shorter than the Windows one since before 1.9.4; it is locked as it is.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

using System.Text.RegularExpressions;
using SiteCheck.Core;

namespace SiteCheck.Tests;

public class ConsentWordingLockTests
{
    // Byte-identical to the text shown by Rampart 1.9.3 (tag v1.9.3).
    private const string Owner193 =
        "I operate this hostname, or I have written permission from the person who operates it, to run this program against it.";

    private const string WindowsRefusal193 =
        "I will not use this program against any hostname I do not operate and for which I do not have written permission. Operation Locked In does not authorize, condone, or accept that use. I understand that using a computer system fraudulently and without colour of right can be a criminal offence in Canada under Criminal Code section 342.1, and that similar laws apply in other countries. This screen is not legal advice.";

    private const string AvaloniaRefusal193 =
        "I will not use this program against any hostname I do not operate and for which I do not have written permission. Operation Locked In does not authorize that use. Unauthorized use can be an offence in Canada under Criminal Code section 342.1. This screen is not legal advice.";

    private static string Read(string file)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "SiteCheck.sln"))) dir = dir.Parent;
        Assert.NotNull(dir);
        return File.ReadAllText(Path.Combine(dir!.FullName, file));
    }

    /// <summary>The text inside the TextBlock of a WPF CheckBox, with the XAML line indentation folded to single spaces.</summary>
    private static string WpfBoxText(string xaml, string name)
    {
        var m = Regex.Match(xaml, "<CheckBox x:Name=\"" + name + "\"[^>]*>\\s*<TextBlock[^>]*>(?<t>[^<]*)</TextBlock>", RegexOptions.CultureInvariant);
        Assert.True(m.Success, name + " not found in the WPF layout");
        return Regex.Replace(m.Groups["t"].Value, "\\s+", " ").Trim();
    }

    private static string AvaloniaBoxText(string axaml, string name)
    {
        var m = Regex.Match(axaml, "<CheckBox Name=\"" + name + "\" Content=\"(?<t>[^\"]*)\"", RegexOptions.CultureInvariant);
        Assert.True(m.Success, name + " not found in the Avalonia layout");
        return m.Groups["t"].Value;
    }

    [Fact]
    public void Windows_permission_boxes_match_1_9_3()
    {
        var xaml = Read("src/SiteCheck.App/MainWindow.xaml");
        Assert.Equal(Owner193, WpfBoxText(xaml, "PermissionBox"));
        Assert.Equal(WindowsRefusal193, WpfBoxText(xaml, "LawBox"));
    }

    [Fact]
    public void Avalonia_permission_boxes_match_1_9_3()
    {
        var axaml = Read("src/SiteCheck.Desktop/MainWindow.axaml");
        Assert.Equal(Owner193, AvaloniaBoxText(axaml, "PermissionBox"));
        Assert.Equal(AvaloniaRefusal193, AvaloniaBoxText(axaml, "LawBox"));
    }

    [Fact]
    public void Shared_strings_match_the_Windows_boxes()
    {
        // MAUI shows LawfulUse; the Windows layout must say the same words.
        Assert.Equal(Owner193, LawfulUse.OwnerAttestation);
        Assert.Equal(WindowsRefusal193, LawfulUse.RefusalAttestation);
    }
}
