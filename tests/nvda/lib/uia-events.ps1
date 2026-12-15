# CODEMAP FILE: tests/nvda/lib/uia-events.ps1
# Product: Rampart (oli-site-check), read-only public-surface hostname checker
# Role: Counts what the app asks screen readers to read. Listens, read only, for UI Automation LiveRegionChanged events in the Rampart window and prints one line per event with the automation id that raised it, so a test can tell one announcement from two even when NVDA merges back-to-back ones into one phrase.
# Called by: tests/nvda/lib/rampart.js (LiveRegionWatcher), Windows PowerShell 5.1.
# Calls: System.Windows.Automation (UIAutomationClient, .NET Framework 4.7.1 or later).
# Invariants: Read only. Prints READY once the handler is registered, then "EVENT <id>" per event. Stops by itself after -Seconds; the test stops it sooner.
# Map: docs/CODEMAP.md
param([Parameter(Mandatory = $true)][int]$ProcessId, [int]$Seconds = 120)
$ErrorActionPreference = 'Stop'
try {
    Add-Type -AssemblyName UIAutomationClient
    Add-Type -AssemblyName UIAutomationTypes
    Add-Type -ReferencedAssemblies UIAutomationClient, UIAutomationTypes, WindowsBase -TypeDefinition @'
using System;
using System.Windows.Automation;
public static class LiveRegionCounter {
    public static void Start(AutomationElement window) {
        Automation.AddAutomationEventHandler(AutomationElementIdentifiers.LiveRegionChangedEvent, window, TreeScope.Subtree,
            (sender, e) => {
                string id;
                try { id = ((AutomationElement)sender).Current.AutomationId; } catch (Exception ex) { id = "(unreadable: " + ex.GetType().Name + ")"; }
                lock (typeof(LiveRegionCounter)) { Console.Out.WriteLine("EVENT " + id); Console.Out.Flush(); }
            });
    }
}
'@
    $A = [System.Windows.Automation.AutomationElement]
    $cond = New-Object System.Windows.Automation.PropertyCondition($A::ProcessIdProperty, $ProcessId)
    $win = $A::RootElement.FindFirst([System.Windows.Automation.TreeScope]::Children, $cond)
    if (-not $win) { throw "no top-level window for process $ProcessId" }
    [LiveRegionCounter]::Start($win)
    [Console]::Out.WriteLine('READY'); [Console]::Out.Flush()
} catch {
    [Console]::Out.WriteLine("ERROR $($_.Exception.Message)"); [Console]::Out.Flush()
    exit 1
}
$deadline = (Get-Date).AddSeconds($Seconds)
while ((Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 200 }
[System.Windows.Automation.Automation]::RemoveAllEventHandlers()
