// CODEMAP FILE: tests/nvda/uia-reader/Program.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker
// Role: Read-only UI Automation facts for the NVDA tests. "read <pid>" prints one line of JSON: which control has keyboard focus (and whether it is in that process), what the hostname box holds, the live settings of the status line and the permission note, and the results list's type and name (null while it is collapsed). "watch <pid>" prints READY, then one "EVENT <automation id>" line per LiveRegionChanged event in that window, so a test can count announcements even when NVDA merges two into one phrase.
// Called by: tests/nvda/lib/rampart.js (readUia, LiveRegionWatcher).
// Calls: FlaUI UIA3.
// Invariants: Read only. Any read that fails is reported in "error" (read) or as an "ERROR" line (watch), never swallowed, so a broken read is not mistaken for focus leaving Rampart. watch stops by itself after 180 seconds.
// Map: docs/CODEMAP.md
using System.Text.Json;
using FlaUI.Core.AutomationElements;
using FlaUI.Core.Definitions;
using FlaUI.UIA3;

if (args.Length != 2 || !int.TryParse(args[1], out var pid) || args[0] is not ("read" or "watch"))
{
    Console.Error.WriteLine("Usage: UiaReader read|watch <process id>");
    return 2;
}

using var automation = new UIA3Automation();

AutomationElement Window()
{
    var desktop = automation.GetDesktop();
    return desktop.FindFirstChild(cf => cf.ByProcessId(pid))
        ?? throw new InvalidOperationException($"no top-level window for process {pid}");
}

if (args[0] == "watch")
{
    try
    {
        var window = Window();
        var gate = new object();
        using var handler = window.RegisterAutomationEvent(automation.EventLibrary.Element.LiveRegionChangedEvent, TreeScope.Subtree,
            (sender, _) =>
            {
                string id;
                try { id = sender.Properties.AutomationId.ValueOrDefault ?? ""; }
                catch (Exception ex) { id = $"(unreadable: {ex.GetType().Name})"; }
                lock (gate) { Console.Out.WriteLine($"EVENT {id}"); Console.Out.Flush(); }
            });
        lock (gate) { Console.Out.WriteLine("READY"); Console.Out.Flush(); }
        Thread.Sleep(TimeSpan.FromSeconds(180));
        return 0;
    }
    catch (Exception ex)
    {
        Console.Out.WriteLine($"ERROR {ex.GetType().Name}: {ex.Message}");
        Console.Out.Flush();
        return 1;
    }
}

var errors = new List<string>();
var result = new Dictionary<string, object?>
{
    ["focusInApp"] = false, ["focusId"] = "", ["focusName"] = "", ["hostText"] = null,
    ["statusLive"] = null, ["noteLive"] = null, ["sectionList"] = null, ["error"] = null,
};
try
{
    var f = automation.FocusedElement();
    if (f is not null)
    {
        result["focusInApp"] = f.Properties.ProcessId.ValueOrDefault == pid;
        result["focusId"] = f.Properties.AutomationId.ValueOrDefault ?? "";
        var name = f.Properties.Name.ValueOrDefault ?? "";
        result["focusName"] = name.Length > 80 ? name[..80] : name;
    }
}
catch (Exception ex) { errors.Add($"reading focus: {ex.GetType().Name}: {ex.Message}"); }

try
{
    var window = Window();
    AutomationElement Find(string id) => window.FindFirstDescendant(cf => cf.ByAutomationId(id))
        ?? throw new InvalidOperationException($"no control with automation id {id}");
    result["hostText"] = Find("HostBox").Patterns.Value.Pattern.Value.Value;
    result["statusLive"] = Find("StatusText").Properties.LiveSetting.Value.ToString();
    result["noteLive"] = Find("ConsentNote").Properties.LiveSetting.Value.ToString();
    // Collapsed until a report arrives (since 1.9.5), so not finding it is a fact (null), not a failed read.
    var list = window.FindFirstDescendant(cf => cf.ByAutomationId("SectionList"));
    result["sectionList"] = list is null ? null : new Dictionary<string, string>
    {
        ["type"] = list.Properties.ControlType.Value.ToString(),
        ["name"] = list.Properties.Name.ValueOrDefault ?? "",
    };
}
catch (Exception ex) { errors.Add($"reading the Rampart window: {ex.GetType().Name}: {ex.Message}"); }

if (errors.Count > 0) result["error"] = string.Join("; ", errors);
Console.Out.WriteLine(JsonSerializer.Serialize(result));
return 0;
