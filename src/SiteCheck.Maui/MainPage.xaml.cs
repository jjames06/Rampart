// CODEMAP FILE: src/SiteCheck.Maui/MainPage.xaml.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.5
// Role: MAUI shell. Same Core as WPF. Share sheet instead of Win32 SaveFileDialog.
// Called by: User on iPhone/Android once stores accept the build.
// Calls: Checker, FindingGuide, ReportText.
// Invariants: Do not upload reports to Operation Locked In. LICENSE.MOBILE for store binaries.
// Sisters: Bastion (bastion-hardening) hardens the local Windows PC. bastion-web is the public storefront and hosts /rampart plus the GitHub asset redirect. oli-web-kits client brochures should already 404 the probe paths this checker GETs.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

using SiteCheck.Core;

namespace SiteCheck.Maui;

/// <summary>
/// MAUI shell for iPhone/Android. Same Core as WPF. Store binaries use LICENSE.MOBILE.
/// Reports leave the device only through the OS share sheet. See docs/CODEMAP.md.
/// </summary>

public partial class MainPage : ContentPage
{
    private CheckReport? _report;
    private CancellationTokenSource? _runCts;

    public MainPage()
    {
        InitializeComponent();
        PermissionLabel.Text = LawfulUse.OwnerAttestation;
        LawLabel.Text = LawfulUse.RefusalAttestation;
    }

    private void Consent_Changed(object? sender, CheckedChangedEventArgs e)
    {
        // Pressable while no check runs, so a press can say what is missing (ConsentFlow.Decide is the gate).
        RunButton.IsEnabled = _runCts is null;
    }

    private void Say(string text)
    {
        StatusText.Text = text;
        SemanticScreenReader.Default.Announce(text);
    }

    /// <summary>
    /// Locks the hostname, scope and permission boxes while a check runs, as the Windows and
    /// Avalonia shells do, so nothing typed or ticked mid-run looks like consent for the next check.
    /// </summary>
    private void SetBusy(bool busy)
    {
        HostBox.IsEnabled = !busy;
        PermissionBox.IsEnabled = !busy;
        LawBox.IsEnabled = !busy;
        StandardScope.IsEnabled = !busy;
        AssessmentScope.IsEnabled = !busy;
        RunButton.IsEnabled = !busy;
        CancelButton.IsVisible = busy;
        if (busy) SaveButton.IsEnabled = false;
    }

    private CheckScope SelectedScope() =>
        AssessmentScope.IsChecked ? CheckScope.AuthorizedAssessment : CheckScope.Standard;

    private void Cancel_Clicked(object? sender, EventArgs e)
    {
        try { _runCts?.Cancel(); }
        catch (ObjectDisposedException) { }
        StatusText.Text = "Stopping this check.";
    }

    private async void Run_Clicked(object? sender, EventArgs e)
    {
        var owner = PermissionBox.IsChecked;
        var law = LawBox.IsChecked;
        var host = HostBox.Text?.Trim() ?? "";
        switch (ConsentFlow.Decide(owner, law, host))
        {
            case StartDecision.NeedConsent:
                Say(ConsentFlow.MissingConsentMessage(owner, law));
                (owner ? LawBox : PermissionBox).Focus();
                return;
            case StartDecision.NeedHostname:
                Say(ConsentFlow.HostnameMissingMessage);
                HostBox.Focus();
                return;
        }
        var outcome = RunOutcome.Failed;

        _runCts?.Cancel();
        _runCts?.Dispose();
        _runCts = new CancellationTokenSource();
        var ct = _runCts.Token;
        SetBusy(true);
        // The focused control was just turned off; move focus to Stop this check.
        MoveFocus(ConsentFlow.FocusWhenCheckStarts);
        FindingsHost.Children.Clear();
        SummaryText.IsVisible = false;
        StatusText.Text = "Resolving public Internet addresses.";
        var progress = new Progress<string>(msg => MainThread.BeginInvokeOnMainThread(() => StatusText.Text = msg));
        try
        {
            _report = await Checker.RunAsync(host, progress, ct, SelectedScope());
            outcome = RunOutcome.Finished;
            var attn = _report.Findings.Count(f => f.State == FindingState.Attention);
            var missing = _report.Findings.Count(f => f.State == FindingState.NotFound);
            var incomplete = _report.Findings.Count(f => f.State == FindingState.Incomplete);
            var present = _report.Findings.Count(f => f.State == FindingState.Present);
            SummaryText.Text =
                $"{_report.Hostname}  ·  {attn} need attention, {missing} not found, {incomplete} could not complete, {present} present. {_report.NextSteps.Count} next step{(_report.NextSteps.Count == 1 ? "" : "s")}.";
            SummaryText.IsVisible = true;
            StatusText.Text = SummaryText.Text;
            foreach (var f in _report.Findings.OrderBy(x => ReportText.Rank(x.State)))
            {
                FindingsHost.Children.Add(BuildCard(f, FindingGuide.For(f, _report.NextSteps)));
            }
            SaveButton.IsEnabled = true;
        }
        catch (OperationCanceledException)
        {
            outcome = RunOutcome.Stopped;
            StatusText.Text = "The check was stopped. Nothing further was requested from the hostname.";
        }
        catch (CheckException ex)
        {
            outcome = ConsentFlow.OutcomeForRefusal(host);
            StatusText.Text = ex.Message;
        }
        catch (Exception)
        {
            outcome = RunOutcome.Failed;
            StatusText.Text = "The check did not finish. Confirm the hostname is public, that you have permission, and try again.";
        }
        finally
        {
            _runCts?.Dispose();
            _runCts = null;
            SetBusy(false);
            // Stop this check is now hidden: move focus to the next step, then announce the result.
            MoveFocus(ConsentFlow.FocusAfterCheck(outcome));
            if (ConsentFlow.ClearsConsent(outcome))
            {
                PermissionBox.IsChecked = false;
                LawBox.IsChecked = false;
                Say(StatusText.Text + " " + ConsentFlow.ClearedNote);
            }
            else
            {
                SemanticScreenReader.Default.Announce(StatusText.Text);
            }
        }
    }

    /// <summary>
    /// Moves focus to the target. Stop this check is made visible a moment before, and the first
    /// Focus() can be refused until layout runs, so a refused move is tried once more on the next
    /// dispatcher turn, only if the control is still visible and on (as WPF and Avalonia do).
    /// </summary>
    private void MoveFocus(FocusTarget target)
    {
        var element = FocusElement(target);
        if (element.Focus()) return;
        Dispatcher.Dispatch(() =>
        {
            if (element.IsVisible && element.IsEnabled) element.Focus();
        });
    }

    private VisualElement FocusElement(FocusTarget target) => target switch
    {
        FocusTarget.StopButton => CancelButton,
        FocusTarget.FirstPermissionBox => PermissionBox,
        _ => HostBox,
    };

    private View BuildCard(Finding f, NextStep? step)
    {
        var stack = new VerticalStackLayout { Padding = 16, Spacing = 8 };
        stack.Children.Add(new Label { Text = f.Title, FontAttributes = FontAttributes.Bold, FontSize = 18 });
        stack.Children.Add(new Label { Text = ReportText.StateLabel(f.State), TextColor = Color.FromArgb("#2DD4BF"), FontSize = 12 });
        stack.Children.Add(new Label { Text = f.Observation, TextColor = Color.FromArgb("#C5D0DE"), LineBreakMode = LineBreakMode.WordWrap });

        stack.Children.Add(new Label { Text = "How this was gathered", TextColor = Color.FromArgb("#5EEAD4"), FontAttributes = FontAttributes.Bold, FontSize = 12, Margin = new Thickness(0, 8, 0, 0) });
        stack.Children.Add(new Label { Text = f.Method, TextColor = Color.FromArgb("#C5D0DE"), LineBreakMode = LineBreakMode.WordWrap });
        stack.Children.Add(new Label { Text = "What this does not mean", TextColor = Color.FromArgb("#5EEAD4"), FontAttributes = FontAttributes.Bold, FontSize = 12, Margin = new Thickness(0, 8, 0, 0) });
        stack.Children.Add(new Label { Text = f.Caveat, TextColor = Color.FromArgb("#C5D0DE"), LineBreakMode = LineBreakMode.WordWrap });

        if (FindingGuide.ShowsWhen(step) && step != null)
        {
            stack.Children.Add(new Label { Text = "When to do this / when to skip", TextColor = Color.FromArgb("#5EEAD4"), FontAttributes = FontAttributes.Bold, Margin = new Thickness(0, 8, 0, 0) });
            if (!string.IsNullOrWhiteSpace(step.WhenTo))
                stack.Children.Add(new Label { Text = step.WhenTo, LineBreakMode = LineBreakMode.WordWrap });
            if (!string.IsNullOrWhiteSpace(step.WhenNot))
                stack.Children.Add(new Label { Text = step.WhenNot, TextColor = Color.FromArgb("#C5D0DE"), LineBreakMode = LineBreakMode.WordWrap });
        }

        if (FindingGuide.ShowsHowTo(f, step) && step != null)
        {
            stack.Children.Add(new Label { Text = "How to fix this", TextColor = Color.FromArgb("#5EEAD4"), FontAttributes = FontAttributes.Bold, Margin = new Thickness(0, 8, 0, 0) });
            stack.Children.Add(new Label { Text = step.Title, FontAttributes = FontAttributes.Bold, LineBreakMode = LineBreakMode.WordWrap });
            stack.Children.Add(new Label { Text = step.Body, TextColor = Color.FromArgb("#C5D0DE"), LineBreakMode = LineBreakMode.WordWrap });
            foreach (var line in step.Lines!)
            {
                var row = new VerticalStackLayout { Spacing = 6, Padding = 10, BackgroundColor = Color.FromArgb("#0C1220") };
                row.Children.Add(new Label { Text = line.Text, LineBreakMode = LineBreakMode.WordWrap });
                if (!string.IsNullOrWhiteSpace(line.Copy))
                {
                    row.Children.Add(new Label { Text = line.Copy, TextColor = Color.FromArgb("#5EEAD4"), FontFamily = "Courier", LineBreakMode = LineBreakMode.WordWrap });
                    var copy = line.Copy;
                    var btn = new Button { Text = "Copy", BackgroundColor = Colors.Transparent, TextColor = Color.FromArgb("#5EEAD4"), Padding = new Thickness(10, 6) };
                    btn.Clicked += async (_, _) =>
                    {
                        await Clipboard.Default.SetTextAsync(copy);
                        StatusText.Text = "Copied a how-to line.";
                    };
                    row.Children.Add(btn);
                }
                stack.Children.Add(row);
            }
        }

        return new Border
        {
            Stroke = Color.FromArgb("#243247"),
            BackgroundColor = Color.FromArgb("#162033"),
            StrokeShape = new Microsoft.Maui.Controls.Shapes.RoundRectangle { CornerRadius = 16 },
            Content = stack
        };
    }

    private async void Save_Clicked(object? sender, EventArgs e)
    {
        if (_report is null) return;
        var text = ReportText.Format(_report);
        // Share is the user's choice. The app sandbox is the at-rest boundary on phone; we do not pack the binary.
        await Share.Default.RequestAsync(new ShareTextRequest
        {
            Title = "Rampart report",
            Text = text
        });
    }
}
