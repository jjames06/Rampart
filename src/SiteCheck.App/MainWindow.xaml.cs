// CODEMAP FILE: src/SiteCheck.App/MainWindow.xaml.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.6
// Role: Windows WPF shell for Rampart.exe. Consent → Checker.RunAsync → FindingGuide → ReportProtect on save.
// Called by: User. Enter in the hostname box or a permission box runs a check (ConsentFlow.EnterStartsCheck); Escape stops a running check.
// Calls: SiteCheck.Core only for the actual check.
// Invariants: Must stay in lockstep with Desktop and Maui (same cards, same how-to). Do not add Windows-only findings.
// Sisters: Bastion (bastion-hardening) hardens the local Windows PC. bastion-web is the public storefront and hosts /rampart plus the GitHub asset redirect. oli-web-kits client brochures should already 404 the probe paths this checker GETs.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Threading;
using Microsoft.Win32;
using SiteCheck.Core;

namespace SiteCheck.App;

/// <summary>
/// Windows WPF shell for Rampart.exe. See docs/CODEMAP.md.
/// Consent UI → Checker.RunAsync → FindingGuide for card chrome → ReportProtect on save.
/// Must stay in lockstep with SiteCheck.Desktop and SiteCheck.Maui.
/// </summary>
public partial class MainWindow : Window
{
    private CheckReport? _report;
    private CancellationTokenSource? _runCts;

    static MainWindow() => ScrollBarNames.Register();

    public MainWindow()
    {
        InitializeComponent();
        DarkTitleBar.Apply(this);
        ConsentNote.Text = ConsentFlow.FirstUseNote;
        UpdateRunHint();
        ScopeGroup.PreviewGotKeyboardFocus += ScopeGroup_PreviewGotKeyboardFocus;
        ContentRendered += (_, _) => ScrollBarNames.NameAll(this);
        HostBox.Focus();
    }

    /// <summary>
    /// Radio group behaviour: Tab or Shift+Tab into the scope choices lands on the chosen one. WPF's Once mode on its
    /// own returns to whichever choice the arrow keys last visited, which may not be the chosen one. Only a Tab or
    /// Shift+Tab press is redirected: a click, an arrow key or a screen reader moving focus is left alone.
    /// </summary>
    internal static RadioButton? KeyboardEntryTarget(RadioButton standard, RadioButton assessment, object? newFocus, object? oldFocus, Visual group, bool fromTab)
    {
        if (!fromTab || newFocus is not RadioButton target || target.IsChecked == true) return null;
        if (!group.IsAncestorOf(target)) return null;
        if (oldFocus is Visual old && (old == group || group.IsAncestorOf(old))) return null;
        var chosen = standard.IsChecked == true ? standard : assessment.IsChecked == true ? assessment : null;
        return chosen is { IsEnabled: true } && chosen != target ? chosen : null;
    }

    private bool _scopeFocusFallback;
    private bool _tabFocusMove;

    private void ScopeGroup_PreviewGotKeyboardFocus(object sender, KeyboardFocusChangedEventArgs e)
    {
        if (_scopeFocusFallback) return;
        var chosen = KeyboardEntryTarget(StandardScope, AssessmentScope, e.NewFocus, e.OldFocus, ScopeGroup, _tabFocusMove);
        if (chosen is null) return;
        e.Handled = true;
        // The original move was cancelled; if the chosen scope cannot take focus, let it land where Tab meant it to.
        var target = (RadioButton)e.NewFocus;
        Dispatcher.BeginInvoke(() =>
        {
            if (chosen.Focus()) return;
            _scopeFocusFallback = true;
            try { target.Focus(); } finally { _scopeFocusFallback = false; }
        }, DispatcherPriority.Input);
    }

    private void Window_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        // Tab and Shift+Tab move focus while this key press is handled. Remember that for the scope redirect, and
        // forget it once the press is done, so a later focus move (a screen reader, a click) is left alone.
        if (e.Key == Key.Tab)
        {
            _tabFocusMove = true;
            Dispatcher.BeginInvoke(() => _tabFocusMove = false, DispatcherPriority.Input);
        }
        if (e.Key == Key.Escape && _runCts != null)
        {
            e.Handled = true;
            Cancel_Click(sender, e);
            return;
        }
        // Enter means Check this hostname only from the hostname box or a permission box.
        // Everywhere else (Save report, Copy report, Open report, Stop this check, footer links)
        // the focused control keeps its own Enter behaviour.
        if (e.Key == Key.Enter && ConsentFlow.EnterStartsCheck(EnterTargetOf(), _runCts is not null))
        {
            e.Handled = true;
            Run_Click(sender, e);
        }
    }

    private EnterTarget EnterTargetOf()
    {
        if (HostBox?.IsKeyboardFocusWithin == true) return EnterTarget.HostnameBox;
        if (PermissionBox?.IsKeyboardFocusWithin == true || LawBox?.IsKeyboardFocusWithin == true) return EnterTarget.PermissionBox;
        return EnterTarget.Other;
    }

    private void Consent_Changed(object sender, RoutedEventArgs e)
    {
        // Once the missing box is ticked, the "tick the first box" prompt is no longer true.
        if (ConsentNote is not null && PermissionBox?.IsChecked == true && LawBox?.IsChecked == true
            && ConsentNote.Text != ConsentFlow.ClearedNote)
        {
            ConsentNote.Text = ConsentFlow.FirstUseNote;
        }
        UpdateRunEnabled();
    }

    private void Scope_Changed(object sender, RoutedEventArgs e) => UpdateRunEnabled();

    private void UpdateRunEnabled()
    {
        if (PermissionBox is null || LawBox is null || RunButton is null) return;
        // The button stays pressable while no check runs, so a press can say what is missing
        // (ConsentFlow.Decide is the gate). It is off only while a check is running.
        RunButton.IsEnabled = _runCts is null;
        UpdateRunHint();
    }

    private void HostBox_TextChanged(object sender, TextChangedEventArgs e) => UpdateRunHint();

    /// <summary>
    /// Says in plain words what each check needs. Text comes from ConsentFlow.Hint. Never changes
    /// the permission wording and never runs anything. The consent boxes stay the only gate.
    /// </summary>
    private void UpdateRunHint()
    {
        if (RunHint is null || PermissionBox is null || LawBox is null || HostBox is null) return;
        var text = ConsentFlow.Hint(PermissionBox.IsChecked == true, LawBox.IsChecked == true, HostBox.Text, _report is not null, _runCts is not null);
        RunHint.Text = text;
        RunHint.Visibility = text.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
    }

    /// <summary>
    /// Asks screen readers to read a live region now. WPF does not raise LiveRegionChanged by
    /// itself; it is queued after the text change (and after any focus retry, which runs at
    /// Loaded priority) so Narrator does not drop it and reads the newly focused control first.
    /// </summary>
    private static void Announce(FrameworkElement element)
    {
        element.Dispatcher.BeginInvoke(DispatcherPriority.Background, () =>
        {
            var peer = UIElementAutomationPeer.FromElement(element) ?? UIElementAutomationPeer.CreatePeerForElement(element);
            peer?.RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
        });
    }

    /// <summary>
    /// Announces with the given UIA live setting. Assertive interrupts the screen reader (Microsoft
    /// Learn, AutomationLiveSetting), so it is kept for the answer to an unticked press; the note
    /// after a check is polite, so it never cuts off the name of the box that just took focus.
    /// </summary>
    private static void Announce(FrameworkElement element, AutomationLiveSetting live)
    {
        AutomationProperties.SetLiveSetting(element, live);
        Announce(element);
    }

    private void SetStatus(string text)
    {
        StatusText.Text = text;
        Announce(StatusText);
    }

    /// <summary>Clears both boxes on purpose after a check. The note is set and announced by Run_Click after focus moves.</summary>
    private void ClearConsentForNextCheck()
    {
        PermissionBox.IsChecked = false;
        LawBox.IsChecked = false;
    }

    private CheckScope SelectedScope() =>
        AssessmentScope?.IsChecked == true ? CheckScope.AuthorizedAssessment : CheckScope.Standard;

    private async void Run_Click(object sender, RoutedEventArgs e)
    {
        var owner = PermissionBox.IsChecked == true;
        var law = LawBox.IsChecked == true;
        switch (ConsentFlow.Decide(owner, law, HostBox.Text))
        {
            case StartDecision.NeedConsent:
                // Do not silently do nothing: name the box and move keyboard focus to it.
                // Shown once, in the note beside the boxes, and announced once. Assertive: it answers
                // the press just made, and the box that takes focus has a long name.
                // The status line keeps what it said before, so the sentence does not appear twice.
                var missing = ConsentFlow.MissingConsentMessage(owner, law);
                ConsentNote.Text = missing;
                Announce(ConsentNote, AutomationLiveSetting.Assertive);
                (owner ? LawBox : PermissionBox).Focus();
                return;
            case StartDecision.NeedHostname:
                SetStatus(ConsentFlow.HostnameMissingMessage);
                HostBox.Focus();
                return;
        }

        _runCts?.Cancel();
        _runCts?.Dispose();
        _runCts = new CancellationTokenSource();
        var ct = _runCts.Token;

        SetBusy(true);
        // The focused control was just turned off; move focus to Stop this check (WCAG 2.4.3).
        MoveFocus(ConsentFlow.FocusWhenCheckStarts);
        StatusText.Text = "Resolving public Internet addresses.";
        SectionList.ItemsSource = null;
        SectionList.Visibility = Visibility.Collapsed;
        NextList.ItemsSource = null;
        StackList.ItemsSource = null;
        LimitsBox.Visibility = Visibility.Collapsed;
        NextBox.Visibility = Visibility.Collapsed;
        SummaryBox.Visibility = Visibility.Collapsed;
        _report = null;

        var progress = new Progress<string>(msg => StatusText.Text = msg);
        var outcome = RunOutcome.Failed;
        var hostText = HostBox.Text;
        try
        {
            var report = await Checker.RunAsync(hostText, progress, ct, SelectedScope());
            outcome = RunOutcome.Finished;
            ShowReport(report);
            StatusText.Text = SummaryBody.Text;
            CopyButton.IsEnabled = true;
            SaveButton.IsEnabled = true;
        }
        catch (OperationCanceledException)
        {
            outcome = RunOutcome.Stopped;
            StatusText.Text = "The check was stopped. Nothing further was requested from the hostname.";
        }
        catch (CheckException ex)
        {
            outcome = ConsentFlow.OutcomeForRefusal(hostText);
            StatusText.Text = ex.Message;
        }
        catch (Exception)
        {
            outcome = RunOutcome.Failed;
            StatusText.Text = "The check did not finish. Confirm the hostname is public, that you have permission, and try again.";
        }
        finally
        {
            // Clear the token source first so SetBusy(false) sees that no check is running
            // and turns Check this hostname back on for the next run.
            _runCts?.Dispose();
            _runCts = null;
            SetBusy(false);
            // Per-check confirmation: every check that reached the network needs a fresh tick of
            // both boxes. A refused hostname started nothing, so the boxes stay as they were.
            if (ConsentFlow.ClearsConsent(outcome)) ClearConsentForNextCheck();
            // The note fits what happened: cleared, or kept after a refused hostname.
            ConsentNote.Text = ConsentFlow.NoteAfterCheck(outcome);
            // Stop this check is now hidden. Move focus to the next step (the first box, or the
            // hostname box after a refused hostname), then announce the status line and the note,
            // both polite, so a screen reader reads the field it lands on first.
            MoveFocus(ConsentFlow.FocusAfterCheck(outcome));
            Announce(StatusText);
            Announce(ConsentNote, AutomationLiveSetting.Polite);
            Announce(RunHint); // PLANTED BUG for the L-B proof: a third live announcement. Reverted in the next commit.
        }
    }

    /// <summary>
    /// Puts a finished report on screen: the summary, the next steps, the findings list (hidden until now, so an
    /// empty list is never on screen) and the limits.
    /// </summary>
    internal void ShowReport(CheckReport report)
    {
        _report = report;
        SectionList.ItemsSource = ToSections(report.Findings, report.NextSteps);
        SectionList.Visibility = Visibility.Visible;
        if (report.NextSteps.Count > 0)
        {
            NextList.ItemsSource = report.NextSteps;
            NextBox.Visibility = Visibility.Visible;
        }
        LimitsList.ItemsSource = report.Limits;
        LimitsBox.Visibility = Visibility.Visible;
        SummaryTitle.Text = report.Hostname;
        SummaryScope.Text = report.Authorization.ScopeName;
        var attn = report.Findings.Count(f => f.State == FindingState.Attention);
        var missing = report.Findings.Count(f => f.State == FindingState.NotFound);
        var incomplete = report.Findings.Count(f => f.State == FindingState.Incomplete);
        var present = report.Findings.Count(f => f.State == FindingState.Present);
        var extra = report.NextSteps.Count == 0
            ? "No further steps were generated for this run."
            : $"{report.NextSteps.Count} next step{(report.NextSteps.Count == 1 ? "" : "s")} apply to this run.";
        SummaryBody.Text = $"Checked {report.CheckedAt:yyyy-MM-dd HH:mm} UTC using {string.Join(", ", report.PublicAddresses)}. {attn} need attention, {missing} not found, {incomplete} could not complete, {present} present. {extra}";
        StackList.ItemsSource = report.Stack
            .Select(s => s.Version is null ? s.Product : $"{s.Product} {s.Version}")
            .ToList();
        SummaryBox.Visibility = Visibility.Visible;
    }

    private UIElement FocusElement(FocusTarget target) => target switch
    {
        FocusTarget.StopButton => CancelButton,
        FocusTarget.FirstPermissionBox => PermissionBox,
        _ => HostBox,
    };

    /// <summary>
    /// Moves keyboard focus to the target. A control that was just made visible may not take focus
    /// until layout runs, so a refused move is tried once more after layout, and only if the
    /// control is still visible and on by then.
    /// </summary>
    private void MoveFocus(FocusTarget target)
    {
        var element = FocusElement(target);
        if (element.Focus()) return;
        Dispatcher.BeginInvoke(DispatcherPriority.Loaded, () =>
        {
            if (element.IsVisible && element.IsEnabled) element.Focus();
        });
    }

    private bool _bringingIntoView;

    /// <summary>
    /// When Tab (or a focus move) scrolls a control into view, scroll 12 px further on every side,
    /// so the focus ring drawn 4 px outside the control is not cut off at the edge of the view.
    /// </summary>
    private void Content_RequestBringIntoView(object sender, RequestBringIntoViewEventArgs e)
    {
        if (_bringingIntoView || e.TargetObject is not FrameworkElement target) return;
        var area = e.TargetRect.IsEmpty ? new Rect(target.RenderSize) : e.TargetRect;
        area.Inflate(12, 12);
        e.Handled = true;
        _bringingIntoView = true;
        try { target.BringIntoView(area); }
        finally { _bringingIntoView = false; }
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            _runCts?.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // The run already finished.
        }
        StatusText.Text = "Stopping this check.";
    }

    // Turns the spinner while a check runs. Windows "Show animations" off (ClientAreaAnimation false)
    // keeps the spinner still; the bar and the "Check in progress" label still show the run is working.
    private void SetSpinner(bool busy)
    {
        BusySpinnerRotate.BeginAnimation(RotateTransform.AngleProperty, null);
        if (!busy || !SystemParameters.ClientAreaAnimation) return;
        var spin = new DoubleAnimation(0, 360, new Duration(TimeSpan.FromSeconds(1.1)))
        {
            RepeatBehavior = RepeatBehavior.Forever
        };
        BusySpinnerRotate.BeginAnimation(RotateTransform.AngleProperty, spin);
    }

    private void SetBusy(bool busy)
    {
        HostBox.IsEnabled = !busy;
        if (PermissionBox != null) PermissionBox.IsEnabled = !busy;
        if (LawBox != null) LawBox.IsEnabled = !busy;
        if (StandardScope != null) StandardScope.IsEnabled = !busy;
        if (AssessmentScope != null) AssessmentScope.IsEnabled = !busy;
        if (!busy) UpdateRunEnabled();
        else RunButton.IsEnabled = false;
        BusyPanel.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        SetSpinner(busy);
        CancelButton.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        if (busy)
        {
            CopyButton.IsEnabled = false;
            SaveButton.IsEnabled = false;
        }
    }

    private void Copy_Click(object sender, RoutedEventArgs e)
    {
        if (_report is null) return;
        try
        {
            Clipboard.SetText(ReportText.Format(_report));
            StatusText.Text = "Report copied. It contains observations, methods, caveats, and only the next steps that apply. It is not a certificate of security.";
        }
        catch (Exception)
        {
            StatusText.Text = "The clipboard was busy. Try Copy report again, or save the report to a file instead.";
        }
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        if (_report is null) return;
        var safeHost = string.Concat(_report.Hostname.Select(ch => Path.GetInvalidFileNameChars().Contains(ch) ? '-' : ch));
        var dialog = new SaveFileDialog
        {
            Filter = "Text file (*.txt)|*.txt|JSON (*.json)|*.json",
            FileName = $"site-check-{safeHost}-{_report.CheckedAt:yyyyMMdd}.txt"
        };
        if (dialog.ShowDialog() != true) return;
        try
        {
            var json = string.Equals(Path.GetExtension(dialog.FileName), ".json", StringComparison.OrdinalIgnoreCase);
            var body = json ? ReportJson.Format(_report) : ReportText.Format(_report);
            var protect = ProtectFileBox?.IsChecked == true && ReportProtect.WindowsUserProtectAvailable;
            if (protect) body = ReportProtect.ProtectForCurrentWindowsUser(body);
            File.WriteAllText(dialog.FileName, body, Encoding.UTF8);
            StatusText.Text = protect
                ? "Report saved and protected for this Windows user only. Rampart does not upload it. Other accounts on this PC cannot read the file."
                : json
                    ? "JSON report saved on this computer. Rampart does not upload it. Keep it on a disk you already protect if it names versions you have not yet updated."
                    : "Report saved on this computer. Rampart does not upload it. The file is ordinary text; keep it on a disk you already protect if it names versions you have not yet updated.";
        }
        catch (Exception)
        {
            StatusText.Text = "The report could not be saved at that location. Choose another folder, or copy the report instead.";
        }
    }

    private void Open_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Filter = "Text or JSON (*.txt;*.json)|*.txt;*.json|All files (*.*)|*.*"
        };
        if (dialog.ShowDialog() != true) return;
        try
        {
            var raw = File.ReadAllText(dialog.FileName, Encoding.UTF8);
            var text = ReportProtect.LooksProtected(raw)
                ? ReportProtect.UnprotectForCurrentWindowsUser(raw)
                : raw;
            ShowTextWindow("Saved report  ·  Rampart", text, OpenButton);
            StatusText.Text = ReportProtect.LooksProtected(raw)
                ? "Opened a file protected for this Windows user."
                : "Opened a saved report. It is not a live check.";
        }
        catch (CryptographicException)
        {
            StatusText.Text = "This Windows user cannot open that protected file. Save it again while signed in as the account that created it.";
        }
        catch (Exception)
        {
            StatusText.Text = "That file could not be opened. Confirm it is a Rampart report from this computer.";
        }
    }

    private void About_Click(object sender, RoutedEventArgs e)
    {
        var info = System.Reflection.Assembly.GetExecutingAssembly()
            .GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false)
            .OfType<System.Reflection.AssemblyInformationalVersionAttribute>()
            .FirstOrDefault()?.InformationalVersion;
        ShowTextWindow("About Rampart", SiteCheck.Core.AboutInfo.Text(info), sender as IInputElement);
    }

    private void Lawful_Click(object sender, RoutedEventArgs e)
    {
        ShowTextWindow("Lawful use  ·  Rampart", LoadEmbedded("LAWFUL-USE.md") ?? LoadEmbedded("lawful-use.md") ?? "See docs/lawful-use.md in the repository.", sender as IInputElement);
    }

    private void Licence_Click(object sender, RoutedEventArgs e)
    {
        var text = LoadLicenceText();
        ShowTextWindow("Licence and warranty  ·  Rampart", text, sender as IInputElement);
    }

    /// <summary>
    /// Shows text in a modal window. Escape closes it, and focus goes back to the button that
    /// opened it (WCAG 2.4.3), not to the top of the main window.
    /// </summary>
    private void ShowTextWindow(string title, string text, IInputElement? opener)
    {
        var window = new Window
        {
            Title = title,
            Owner = this,
            Width = 760,
            Height = 640,
            MinWidth = 520,
            MinHeight = 400,
            WindowStartupLocation = WindowStartupLocation.CenterOwner
        };
        // Resource references, not copies, so a Windows contrast theme reaches this window live (ContrastTheme).
        window.SetResourceReference(BackgroundProperty, "NavyBrush");
        var box = new System.Windows.Controls.TextBox
        {
            Text = text,
            IsReadOnly = true,
            TextWrapping = TextWrapping.Wrap,
            AcceptsReturn = true,
            BorderThickness = new Thickness(0),
            FontFamily = new FontFamily("Consolas"),
            FontSize = 12,
            Padding = new Thickness(20),
            VerticalScrollBarVisibility = System.Windows.Controls.ScrollBarVisibility.Auto,
            // The text fills the window, so the app focus ring is drawn just inside it, and the
            // caret shows where keyboard reading starts.
            FocusVisualStyle = (Style)FindResource("KeyboardFocusRingInset"),
            IsReadOnlyCaretVisible = true,
        };
        box.SetResourceReference(System.Windows.Controls.Control.BackgroundProperty, "Navy900Brush");
        box.SetResourceReference(System.Windows.Controls.Control.ForegroundProperty, "TextBrush");
        box.SetResourceReference(System.Windows.Controls.Primitives.TextBoxBase.CaretBrushProperty, "TealBrush");
        window.Content = box;
        // Without this, UI Automation named the window after its whole text (a screen reader
        // would start reading the licence as the window name). Name it after its title.
        AutomationProperties.SetName(window, title);
        AutomationProperties.SetName(box, title);
        window.PreviewKeyDown += (_, e) =>
        {
            if (e.Key != Key.Escape) return;
            e.Handled = true;
            window.Close();
        };
        window.Loaded += (_, _) => box.Focus();
        window.ContentRendered += (_, _) => ScrollBarNames.NameAll(window);
        DarkTitleBar.Apply(window);
        window.ShowDialog();
        opener?.Focus();
    }

    private void Email_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = "mailto:Info@operationlockedin.com?subject=Rampart",
                UseShellExecute = true
            });
        }
        catch (Exception)
        {
            StatusText.Text = "Email Info@operationlockedin.com from your own mail program.";
        }
    }

    private static string? LoadEmbedded(string suffix)
    {
        var assembly = Assembly.GetExecutingAssembly();
        var name = assembly.GetManifestResourceNames()
            .FirstOrDefault(n => n.EndsWith(suffix, StringComparison.OrdinalIgnoreCase));
        if (name is null) return null;
        using var stream = assembly.GetManifestResourceStream(name);
        if (stream is null) return null;
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }

    private static string LoadLicenceText()
    {
        var text = LoadEmbedded("LICENSE");
        if (text != null) return text;
        return """
            Rampart
            Copyright (C) 2026 Jesse Mosier-Bowers, operating as Operation Locked In

            This program is free software: you can redistribute it and/or modify
            it under the terms of the GNU General Public License as published by
            the Free Software Foundation, either version 3 of the License, or
            (at your option) any later version.

            This program is distributed in the hope that it will be useful,
            but WITHOUT ANY WARRANTY; without even the implied warranty of
            MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
            GNU General Public License for more details.

            You should have received a copy of the GNU General Public License
            along with this program. If not, see https://www.gnu.org/licenses/.
            """;
    }

    private void CopyLine_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button button) return;
        var text = button.Tag as string;
        if (string.IsNullOrWhiteSpace(text)) return;
        try
        {
            Clipboard.SetText(text);
            StatusText.Text = "Copied a how-to line. Paste it where the steps say to use it.";
        }
        catch (Exception)
        {
            StatusText.Text = "The clipboard was busy. Select the teal line and copy it yourself, or copy the whole report.";
        }
    }

    internal static List<FindingSectionView> ToSections(IReadOnlyList<Finding> findings, IReadOnlyList<NextStep> nextSteps)
    {
        var sections = new List<FindingSectionView>();
        FindingState? last = null;
        var ordered = findings.OrderBy(x => ReportText.Rank(x.State)).ToArray();
        // Cards that share a title (one "Sign-in redirect" card per path, for example) get their
        // position in the Copy button names, so every accessible name stays unique.
        var repeats = ordered.GroupBy(x => x.Title).Where(g => g.Count() > 1).Select(g => g.Key).ToHashSet();
        var seen = new Dictionary<string, int>();
        foreach (var f in ordered)
        {
            if (last != f.State)
            {
                sections.Add(new FindingSectionView { Title = ReportText.SectionName(f.State) });
                last = f.State;
            }
            int? card = null;
            if (repeats.Contains(f.Title)) card = seen[f.Title] = seen.GetValueOrDefault(f.Title) + 1;
            sections[^1].Cards.Add(ToView(f, FindingGuide.For(f, nextSteps), card));
        }
        return sections;
    }

    /// <summary>
    /// The colour group of a finding's label and rail: Present (teal), Attention (amber, also used
    /// for Not found) or Incomplete (muted). The card template picks the named brush for the group
    /// with DynamicResource, so a Windows contrast theme reaches cards already on screen.
    /// </summary>
    internal static string StateKindOf(FindingState state) => state switch
    {
        FindingState.Present => "Present",
        FindingState.NotFound or FindingState.Attention => "Attention",
        _ => "Incomplete"
    };

    private static FindingView ToView(Finding f, NextStep? step, int? card = null)
    {
        var hasFix = FindingGuide.ShowsHowTo(f, step);
        var hasWhen = FindingGuide.ShowsWhen(step);
        var lines = new List<FixLineView>();
        if (hasFix && step!.Lines != null)
        {
            var number = 0;
            foreach (var line in step.Lines)
            {
                number++;
                var hasCopy = !string.IsNullOrWhiteSpace(line.Copy);
                lines.Add(new FixLineView
                {
                    Text = line.Text,
                    Copy = line.Copy ?? "",
                    CopyName = FindingGuide.CopyName(f.Title, number, line, card),
                    CopyHelp = FindingGuide.CopyHelp(line),
                    CopyVisibility = hasCopy ? Visibility.Visible : Visibility.Collapsed
                });
            }
        }
        return new FindingView
        {
            Title = f.Title,
            CardName = f.Title + (card is null ? "" : ", card " + card),
            State = ReportText.StateLabel(f.State),
            StateKind = StateKindOf(f.State),
            Observation = f.Observation,
            Method = f.Method,
            Caveat = f.Caveat,
            HasFix = hasFix,
            FixVisibility = hasFix ? Visibility.Visible : Visibility.Collapsed,
            FixTitle = step?.Title ?? "",
            FixBody = step?.Body ?? "",
            FixLines = lines,
            WhenTo = step?.WhenTo ?? "",
            WhenNot = step?.WhenNot ?? "",
            WhenVisibility = hasWhen ? Visibility.Visible : Visibility.Collapsed
        };
    }
}

public sealed class FixLineView
{
    public string Text { get; set; } = "";
    public string Copy { get; set; } = "";
    /// <summary>Accessible name of this line's Copy button (FindingGuide.CopyName); the visible label stays "Copy".</summary>
    public string CopyName { get; set; } = "";
    /// <summary>Accessible help text of this line's Copy button (FindingGuide.CopyHelp).</summary>
    public string CopyHelp { get; set; } = "";
    public Visibility CopyVisibility { get; set; } = Visibility.Collapsed;
}

public sealed class FindingSectionView
{
    public string Title { get; set; } = "";
    public List<FindingView> Cards { get; set; } = new();
}

public sealed class FindingView
{
    public string Title { get; set; } = "";
    /// <summary>The title, plus ", card 2" when two cards share it. Names the card's expanders ("Details for HTTPS").</summary>
    public string CardName { get; set; } = "";
    public string State { get; set; } = "";
    /// <summary>Present, Attention or Incomplete (<see cref="MainWindow.StateKindOf"/>).</summary>
    public string StateKind { get; set; } = "Incomplete";
    public string Observation { get; set; } = "";
    public string Method { get; set; } = "";
    public string Caveat { get; set; } = "";
    public bool HasFix { get; set; }
    public Visibility FixVisibility { get; set; } = Visibility.Collapsed;
    public string FixTitle { get; set; } = "";
    public string FixBody { get; set; } = "";
    public List<FixLineView> FixLines { get; set; } = new();
    public string WhenTo { get; set; } = "";
    public string WhenNot { get; set; } = "";
    public Visibility WhenVisibility { get; set; } = Visibility.Collapsed;
}
