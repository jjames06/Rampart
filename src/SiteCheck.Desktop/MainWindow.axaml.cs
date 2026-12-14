// CODEMAP FILE: src/SiteCheck.Desktop/MainWindow.axaml.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.4
// Role: Avalonia code-behind. Same Core call graph as WPF.
// Called by: User on Linux/macOS testing builds.
// Calls: Checker, FindingGuide, ReportText. ReportProtect no-op off Windows.
// Invariants: Do not add desktop-only findings. Keep cards identical to Windows.
// Sisters: Bastion (bastion-hardening) hardens the local Windows PC. bastion-web is the public storefront and hosts /rampart plus the GitHub asset redirect. oli-web-kits client brochures should already 404 the probe paths this checker GETs.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

using System.Reflection;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using SiteCheck.Core;

namespace SiteCheck.Desktop;

/// <summary>
/// Avalonia shell for Linux/macOS testing zips (and Windows if built). Same Core as WPF.
/// See docs/CODEMAP.md. DPAPI protect is a no-op off Windows.
/// </summary>

public partial class MainWindow : Window
{
    private CheckReport? _report;
    private CancellationTokenSource? _runCts;

    public MainWindow()
    {
        InitializeComponent();
        PermissionBox.IsCheckedChanged += Consent_Changed;
        LawBox.IsCheckedChanged += Consent_Changed;
        HostBox.TextChanged += (_, _) => UpdateRunHint();
        ConsentNote.Text = ConsentFlow.FirstUseNote;
        UpdateRunEnabled();
        HostBox.Focus();
    }

    private void Consent_Changed(object? sender, RoutedEventArgs e)
    {
        if (PermissionBox.IsChecked == true && LawBox.IsChecked == true && ConsentNote.Text != ConsentFlow.ClearedNote)
            ConsentNote.Text = ConsentFlow.FirstUseNote;
        UpdateRunEnabled();
    }

    private void UpdateRunEnabled()
    {
        // Pressable while no check runs, so a press can say what is missing (ConsentFlow.Decide is the gate).
        RunButton.IsEnabled = _runCts is null;
        UpdateRunHint();
    }

    /// <summary>Says in plain words what each check needs (ConsentFlow.Hint). Never runs anything.</summary>
    private void UpdateRunHint()
    {
        var text = ConsentFlow.Hint(PermissionBox.IsChecked == true, LawBox.IsChecked == true, HostBox.Text, _report is not null, _runCts is not null);
        RunHint.Text = text;
        RunHint.IsVisible = text.Length > 0;
    }

    private CheckScope SelectedScope() =>
        AssessmentScope.IsChecked == true ? CheckScope.AuthorizedAssessment : CheckScope.Standard;

    private async void Run_Click(object? sender, RoutedEventArgs e)
    {
        var owner = PermissionBox.IsChecked == true;
        var law = LawBox.IsChecked == true;
        var host = HostBox.Text?.Trim() ?? "";
        switch (ConsentFlow.Decide(owner, law, host))
        {
            case StartDecision.NeedConsent:
                // Shown once, in the note beside the boxes; the status line keeps what it said before.
                var missing = ConsentFlow.MissingConsentMessage(owner, law);
                ConsentNote.Text = missing;
                (owner ? LawBox : PermissionBox).Focus();
                return;
            case StartDecision.NeedHostname:
                StatusText.Text = ConsentFlow.HostnameMissingMessage;
                HostBox.Focus();
                return;
        }

        _runCts?.Cancel();
        _runCts?.Dispose();
        _runCts = new CancellationTokenSource();
        var ct = _runCts.Token;
        SetBusy(true);
        // The focused control was just turned off; move focus to Stop this check.
        MoveFocus(ConsentFlow.FocusWhenCheckStarts);
        StatusText.Text = "Resolving public Internet addresses.";
        SectionList.ItemsSource = null;
        SummaryBox.IsVisible = false;
        _report = null;
        var progress = new Progress<string>(msg => StatusText.Text = msg);
        var outcome = RunOutcome.Failed;
        try
        {
            var report = await Checker.RunAsync(host, progress, ct, SelectedScope());
            outcome = RunOutcome.Finished;
            _report = report;
            SectionList.ItemsSource = ToSections(report.Findings, report.NextSteps);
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
            SummaryBox.IsVisible = true;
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
            if (ConsentFlow.ClearsConsent(outcome))
            {
                PermissionBox.IsChecked = false;
                LawBox.IsChecked = false;
                ConsentNote.Text = ConsentFlow.ClearedNote;
            }
            UpdateRunEnabled();
            // Stop this check is now hidden: move focus to the next step.
            MoveFocus(ConsentFlow.FocusAfterCheck(outcome));
        }
    }

    private Control FocusElement(FocusTarget target) => target switch
    {
        FocusTarget.StopButton => CancelButton,
        FocusTarget.FirstPermissionBox => PermissionBox,
        _ => HostBox,
    };

    /// <summary>Moves focus to the target; a control made visible a moment ago is tried again after layout.</summary>
    private void MoveFocus(FocusTarget target)
    {
        var element = FocusElement(target);
        if (element.Focus()) return;
        Avalonia.Threading.Dispatcher.UIThread.Post(() =>
        {
            if (element.IsEffectivelyVisible && element.IsEffectivelyEnabled) element.Focus();
        }, Avalonia.Threading.DispatcherPriority.Loaded);
    }

    private void Cancel_Click(object? sender, RoutedEventArgs e)
    {
        try { _runCts?.Cancel(); }
        catch (ObjectDisposedException) { }
        StatusText.Text = "Stopping this check.";
    }

    private void SetBusy(bool busy)
    {
        HostBox.IsEnabled = !busy;
        PermissionBox.IsEnabled = !busy;
        LawBox.IsEnabled = !busy;
        StandardScope.IsEnabled = !busy;
        AssessmentScope.IsEnabled = !busy;
        RunButton.IsEnabled = !busy;
        CancelButton.IsVisible = busy;
        BusyPanel.IsVisible = busy;
        if (busy)
        {
            CopyButton.IsEnabled = false;
            SaveButton.IsEnabled = false;
        }
    }

    private async void Copy_Click(object? sender, RoutedEventArgs e)
    {
        if (_report is null) return;
        var top = TopLevel.GetTopLevel(this);
        if (top?.Clipboard is null) return;
        await top.Clipboard.SetTextAsync(ReportText.Format(_report));
        StatusText.Text = "Report copied. It is not a certificate of security.";
    }

    private async void Save_Click(object? sender, RoutedEventArgs e)
    {
        if (_report is null) return;
        var safeHost = string.Concat(_report.Hostname.Select(ch => Path.GetInvalidFileNameChars().Contains(ch) ? '-' : ch));
        var file = await StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = "Save Rampart report",
            SuggestedFileName = $"site-check-{safeHost}-{_report.CheckedAt:yyyyMMdd}.txt",
            DefaultExtension = "txt",
            FileTypeChoices =
            [
                new FilePickerFileType("Text file") { Patterns = ["*.txt"] },
                new FilePickerFileType("JSON") { Patterns = ["*.json"] }
            ]
        });
        if (file is null) return;
        var json = file.Name.EndsWith(".json", StringComparison.OrdinalIgnoreCase);
        var body = json ? ReportJson.Format(_report) : ReportText.Format(_report);
        var protect = ProtectFileBox?.IsChecked == true && ReportProtect.WindowsUserProtectAvailable;
        if (protect) body = ReportProtect.ProtectForCurrentWindowsUser(body);
        await using var stream = await file.OpenWriteAsync();
        await using var writer = new StreamWriter(stream);
        await writer.WriteAsync(body);
        StatusText.Text = protect
            ? "Report saved and protected for this Windows user only. Rampart does not upload it."
            : "Report saved on this computer. Rampart does not upload it.";
    }

    private void Lawful_Click(object? sender, RoutedEventArgs e) =>
        ShowText("Lawful use  ·  Rampart", LoadEmbedded("LAWFUL-USE.md") ?? "See docs/lawful-use.md in the repository.", sender as Control);

    private void Licence_Click(object? sender, RoutedEventArgs e) =>
        ShowText("Licence and warranty  ·  Rampart", LoadEmbedded("LICENSE") ?? "GNU GPLv3. See LICENSE in the repository.", sender as Control);

    /// <summary>Shows text in its own window. Escape closes it and focus goes back to the button that opened it.</summary>
    private void ShowText(string title, string text, Control? opener)
    {
        var box = new TextBox
        {
            Text = text,
            IsReadOnly = true,
            TextWrapping = TextWrapping.Wrap,
            AcceptsReturn = true,
            FontFamily = new FontFamily("Consolas, Menlo, monospace"),
            FontSize = 12,
            Padding = new Thickness(20),
            Background = new SolidColorBrush(Color.Parse("#0C1220")),
            Foreground = new SolidColorBrush(Color.Parse("#F8FAFC"))
        };
        var window = new Window
        {
            Title = title,
            Width = 760,
            Height = 640,
            Background = new SolidColorBrush(Color.Parse("#070B14")),
            Content = box,
            WindowStartupLocation = WindowStartupLocation.CenterOwner
        };
        window.KeyDown += (_, e) =>
        {
            if (e.Key != Key.Escape) return;
            e.Handled = true;
            window.Close();
        };
        window.Closed += (_, _) => opener?.Focus();
        window.Show(this);
    }

    private async void CopyLine_Click(object? sender, RoutedEventArgs e)
    {
        if (sender is not Button button) return;
        var text = button.Tag as string;
        if (string.IsNullOrWhiteSpace(text)) return;
        var top = TopLevel.GetTopLevel(this);
        if (top?.Clipboard is null) return;
        await top.Clipboard.SetTextAsync(text);
        StatusText.Text = "Copied a how-to line. Paste it where the steps say to use it.";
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

    private static List<FindingSectionView> ToSections(IReadOnlyList<Finding> findings, IReadOnlyList<NextStep> nextSteps)
    {
        var sections = new List<FindingSectionView>();
        FindingState? last = null;
        foreach (var f in findings.OrderBy(x => ReportText.Rank(x.State)))
        {
            if (last != f.State)
            {
                sections.Add(new FindingSectionView { Title = ReportText.SectionName(f.State) });
                last = f.State;
            }
            sections[^1].Cards.Add(ToView(f, FindingGuide.For(f, nextSteps)));
        }
        return sections;
    }

    private static FindingView ToView(Finding f, NextStep? step)
    {
        var teal = new SolidColorBrush(Color.Parse("#2DD4BF"));
        var muted = new SolidColorBrush(Color.Parse("#C5D0DE"));
        var amber = new SolidColorBrush(Color.Parse("#FBBF24"));
        var label = f.State switch
        {
            FindingState.Present => teal,
            FindingState.NotFound => amber,
            FindingState.Attention => amber,
            _ => muted
        };
        var hasFix = FindingGuide.ShowsHowTo(f, step);
        var hasWhen = FindingGuide.ShowsWhen(step);
        var lines = new List<FixLineView>();
        if (hasFix && step!.Lines != null)
        {
            foreach (var line in step.Lines)
            {
                lines.Add(new FixLineView
                {
                    Text = line.Text,
                    Copy = line.Copy ?? "",
                    HasCopy = !string.IsNullOrWhiteSpace(line.Copy)
                });
            }
        }

        return new FindingView
        {
            Title = f.Title,
            State = ReportText.StateLabel(f.State),
            StateBrush = label,
            Observation = f.Observation,
            Method = f.Method,
            Caveat = f.Caveat,
            HasFix = hasFix,
            HasWhen = hasWhen,
            FixTitle = step?.Title ?? "",
            FixBody = step?.Body ?? "",
            FixLines = lines,
            WhenTo = step?.WhenTo ?? "",
            WhenNot = step?.WhenNot ?? ""
        };
    }
}

public sealed class FixLineView
{
    public string Text { get; set; } = "";
    public string Copy { get; set; } = "";
    public bool HasCopy { get; set; }
}

public sealed class FindingSectionView
{
    public string Title { get; set; } = "";
    public List<FindingView> Cards { get; set; } = new();
}

public sealed class FindingView
{
    public string Title { get; set; } = "";
    public string State { get; set; } = "";
    public IBrush StateBrush { get; set; } = Brushes.White;
    public string Observation { get; set; } = "";
    public string Method { get; set; } = "";
    public string Caveat { get; set; } = "";
    public bool HasFix { get; set; }
    public bool HasWhen { get; set; }
    public string FixTitle { get; set; } = "";
    public string FixBody { get; set; } = "";
    public List<FixLineView> FixLines { get; set; } = new();
    public string WhenTo { get; set; } = "";
    public string WhenNot { get; set; } = "";
}
