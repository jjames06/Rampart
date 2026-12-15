// CODEMAP FILE: tests/SiteCheck.Tests/AccessibleNameTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.4
// Role: Locks an accessible name on every input and button in both window layouts (WCAG 2.2 SC 4.1.2 Name, Role, Value; SC 1.3.1 Info and Relationships). A text box needs AutomationProperties.Name or LabeledBy, because a label beside it or a placeholder is not its name. A button, permission box, scope choice or Details header gets its name from its own text content or from AutomationProperties.Name.
// Called by: dotnet test.
// Calls: nothing outside the test project. Reads src/SiteCheck.App/MainWindow.xaml, MainWindow.xaml.cs and src/SiteCheck.Desktop/MainWindow.axaml, MainWindow.axaml.cs as text.
// Invariants: No network. The hostname box is named "Hostname" in both apps.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

using System.Xml.Linq;

namespace SiteCheck.Tests;

public class AccessibleNameTests
{
    private static string Read(string file)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "SiteCheck.sln"))) dir = dir.Parent;
        Assert.NotNull(dir);
        return File.ReadAllText(Path.Combine(dir!.FullName, file));
    }

    // Controls a person types into or picks from: their name never comes from their own content.
    private static readonly string[] Inputs = { "TextBox", "PasswordBox", "ComboBox", "Slider", "NumericUpDown", "AutoCompleteBox", "DatePicker", "ListBox" };

    // Controls whose name comes from their own text content when they have it.
    private static readonly string[] Pressables = { "Button", "CheckBox", "RadioButton", "ToggleButton", "Expander", "RepeatButton", "HyperlinkButton" };

    private static string? Attr(XElement e, string localName) =>
        e.Attributes().FirstOrDefault(a => a.Name.LocalName == localName)?.Value;

    private static bool HasAutomationName(XElement e) =>
        !string.IsNullOrWhiteSpace(Attr(e, "AutomationProperties.Name")) || !string.IsNullOrWhiteSpace(Attr(e, "AutomationProperties.LabeledBy"));

    private static bool HasTextContent(XElement e)
    {
        if (!string.IsNullOrWhiteSpace(Attr(e, "Content")) || !string.IsNullOrWhiteSpace(Attr(e, "Header"))) return true;
        // Text inside the element, such as <CheckBox><TextBlock>...</TextBlock></CheckBox> or an
        // <Expander.Header><TextBlock Text="Details"/></Expander.Header>. Property elements such as
        // Button.Template are skipped, except the Header.
        foreach (var child in e.Elements())
        {
            var name = child.Name.LocalName;
            if (name.Contains('.', StringComparison.Ordinal) && !name.EndsWith(".Header", StringComparison.Ordinal) && !name.EndsWith(".Content", StringComparison.Ordinal)) continue;
            if (!string.IsNullOrWhiteSpace(child.Value)) return true;
            if (child.DescendantsAndSelf().Any(d => !string.IsNullOrWhiteSpace(Attr(d, "Text")))) return true;
        }
        return !string.IsNullOrWhiteSpace(string.Concat(e.Nodes().OfType<XText>().Select(t => t.Value)));
    }

    public static TheoryData<string> Layouts => new()
    {
        "src/SiteCheck.App/MainWindow.xaml",
        "src/SiteCheck.Desktop/MainWindow.axaml",
    };

    [Theory]
    [MemberData(nameof(Layouts))]
    public void Every_input_and_button_in_the_layout_has_an_accessible_name(string layout)
    {
        var doc = XDocument.Parse(Read(layout), LoadOptions.SetLineInfo);
        var missing = new List<string>();
        var seen = 0;
        foreach (var e in doc.Descendants())
        {
            var tag = e.Name.LocalName;
            var label = $"{tag} {Attr(e, "Name") ?? "(no x:Name)"} line {((System.Xml.IXmlLineInfo)e).LineNumber}";
            if (Inputs.Contains(tag))
            {
                seen++;
                if (!HasAutomationName(e)) missing.Add(label + ": needs AutomationProperties.Name");
            }
            else if (Pressables.Contains(tag))
            {
                seen++;
                if (!HasAutomationName(e) && !HasTextContent(e)) missing.Add(label + ": needs text content or AutomationProperties.Name");
            }
        }
        Assert.True(seen >= 10, $"Only {seen} inputs and buttons found in {layout}; the scan is not reading the layout.");
        Assert.True(missing.Count == 0, layout + ":\n" + string.Join("\n", missing));
    }

    [Theory]
    [MemberData(nameof(Layouts))]
    public void The_hostname_box_is_named_Hostname_in_both_apps(string layout)
    {
        var doc = XDocument.Parse(Read(layout), LoadOptions.SetLineInfo);
        var host = doc.Descendants().Single(e => e.Name.LocalName == "TextBox" && Attr(e, "Name") == "HostBox");
        Assert.Equal("Hostname", Attr(host, "AutomationProperties.Name"));
    }

    [Theory]
    [InlineData("src/SiteCheck.App/MainWindow.xaml.cs")]
    [InlineData("src/SiteCheck.Desktop/MainWindow.axaml.cs")]
    public void The_text_window_names_its_read_only_text_box(string code)
    {
        // The Lawful use and Licence windows are built in code: their text box takes the window title as its name.
        var text = Read(code);
        Assert.Contains("AutomationProperties.SetName(box, title);", text, StringComparison.Ordinal);
    }
}
