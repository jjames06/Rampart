# CODEMAP FILE: tests/nvda/lib/uia.ps1
# Product: Rampart (oli-site-check), read-only public-surface hostname checker
# Role: Safety and fact reader for the NVDA tests. Reads, through Windows UI Automation and without changing anything, which control has keyboard focus, what the hostname box holds, the live settings of the status line and the permission note, and the results list's type and name, so a test never presses Space or Check on the wrong control because of what a screen reader said.
# Called by: tests/nvda/lib/rampart.js (Windows PowerShell 5.1).
# Calls: System.Windows.Automation (UIAutomationClient).
# Invariants: Read only. Prints one line of JSON. Reports focus only when it is inside the Rampart process the test started. Any read that fails is reported in "error", never swallowed, so a broken read is not mistaken for focus leaving Rampart.
# Map: docs/CODEMAP.md
param([Parameter(Mandatory = $true)][int]$ProcessId)
$ErrorActionPreference = 'Stop'
$errors = @()
$out = [ordered]@{ focusInApp = $false; focusId = ''; focusName = ''; hostText = $null; statusLive = $null; noteLive = $null; sectionList = $null; error = $null }
try {
    Add-Type -AssemblyName UIAutomationClient
    Add-Type -AssemblyName UIAutomationTypes
    $A = [System.Windows.Automation.AutomationElement]
    $Ids = [System.Windows.Automation.AutomationElementIdentifiers]
} catch { $errors += "loading UI Automation: $($_.Exception.Message)" }

if ($errors.Count -eq 0) {
    try {
        $f = $A::FocusedElement
        if ($f) {
            $out.focusInApp = ($f.Current.ProcessId -eq $ProcessId)
            $out.focusId = $f.Current.AutomationId
            $n = $f.Current.Name
            $out.focusName = if ($n.Length -gt 80) { $n.Substring(0, 80) } else { $n }
        }
    } catch { $errors += "reading focus: $($_.Exception.Message)" }

    try {
        $cond = New-Object System.Windows.Automation.PropertyCondition($A::ProcessIdProperty, $ProcessId)
        $win = $A::RootElement.FindFirst([System.Windows.Automation.TreeScope]::Children, $cond)
        if (-not $win) { throw "no top-level window for process $ProcessId" }
        function Find-Id([string]$id) {
            $c = New-Object System.Windows.Automation.PropertyCondition($A::AutomationIdProperty, $id)
            $e = $win.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $c)
            if (-not $e) { throw "no control with automation id $id" }
            return $e
        }
        $live = @{ 0 = 'Off'; 1 = 'Polite'; 2 = 'Assertive' }
        $out.hostText = (Find-Id 'HostBox').GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value
        $out.statusLive = $live[[int](Find-Id 'StatusText').GetCurrentPropertyValue($Ids::LiveSettingProperty)]
        $out.noteLive = $live[[int](Find-Id 'ConsentNote').GetCurrentPropertyValue($Ids::LiveSettingProperty)]
        $list = Find-Id 'SectionList'
        $out.sectionList = [ordered]@{ type = $list.Current.ControlType.ProgrammaticName; name = $list.Current.Name }
    } catch { $errors += "reading the Rampart window: $($_.Exception.Message)" }
}
if ($errors.Count -gt 0) { $out.error = $errors -join '; ' }
[pscustomobject]$out | ConvertTo-Json -Compress -Depth 3
