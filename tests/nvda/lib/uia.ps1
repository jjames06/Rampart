# CODEMAP FILE: tests/nvda/lib/uia.ps1
# Product: Rampart (oli-site-check), read-only public-surface hostname checker
# Role: Safety reader for the NVDA tests. Reads, through Windows UI Automation and without changing anything, which control has keyboard focus and what the hostname box holds, so a test never presses Space or Check on the wrong control because of what a screen reader said.
# Called by: tests/nvda/lib/rampart.js (Windows PowerShell 5.1).
# Calls: System.Windows.Automation (UIAutomationClient).
# Invariants: Read only. Prints one line of JSON. Reports focus only when it is inside the Rampart process the test started.
# Map: docs/CODEMAP.md
param([Parameter(Mandatory = $true)][int]$ProcessId)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
$A = [System.Windows.Automation.AutomationElement]
$focusId = ''; $focusName = ''; $focusPid = 0; $hostValue = $null
try {
    $f = $A::FocusedElement
    if ($f) {
        $focusPid = $f.Current.ProcessId
        $focusId = $f.Current.AutomationId
        $focusName = $f.Current.Name
    }
} catch { }
try {
    $cond = New-Object System.Windows.Automation.PropertyCondition($A::ProcessIdProperty, $ProcessId)
    $win = $A::RootElement.FindFirst([System.Windows.Automation.TreeScope]::Children, $cond)
    if ($win) {
        $idCond = New-Object System.Windows.Automation.PropertyCondition($A::AutomationIdProperty, 'HostBox')
        $box = $win.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $idCond)
        if ($box) { $hostValue = $box.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value }
    }
} catch { }
[pscustomobject]@{
    focusInApp = ($focusPid -eq $ProcessId)
    focusId    = $focusId
    focusName  = if ($focusName.Length -gt 80) { $focusName.Substring(0, 80) } else { $focusName }
    hostText   = $hostValue
} | ConvertTo-Json -Compress
