// CODEMAP FILE: src/SiteCheck.Desktop/MainWindow.axaml.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.6
// Role: Avalonia code-behind. Same Core call graph as WPF.
// Called by: User on Linux/macOS testing builds.
// Calls: Checker, FindingGuide, ReportText. ReportProtect no-op off Windows.
// Invariants: Do not add desktop-only findings. Keep cards identical to Windows.
// Sisters: Bastion (bastion-hardening) hardens the local Windows PC. bastion-web is the public storefront and hosts /rampart plus the GitHub asset redirect. oli-web-kits client brochures should already 404 the probe paths this checker GETs.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

using System.Reflection;
using Avalonia;
using Avalonia.Automation;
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
    // True when the last input was a key press, false after a pointer press. A focus move made by
    // code passes NavigationMethod.Tab only after a key press, so the focus ring shows for keyboard
    // users and not after a click.
    private bool _keyboardLast = true;

    public MainWindow()
    {
        InitializeComponent();
        AddHandler(KeyDownEvent, (_, _) => _keyboardLast = true, RoutingStrategies.Tunnel, handledEventsToo: true);
        AddHandler(PointerPressedEvent, (_, _) => _keyboardLast = false, RoutingStrategies.Tunnel, handledEventsToo: true);
        PermissionBox.IsCheckedChanged += Consent_Changed;
        LawBox.IsCheckedChanged += Consent_Changed;
        HostBox.TextChanged += (_, _) => UpdateRunHint();
        ConsentNote.Text = ConsentFlow.FirstUseNote;
        UpdateRunEnabled();
        // Focus() in the constructor runs before the window is shown and does nothing, so focus
        // started on the window itself. Move it to the hostname box once the window is open.
        Opened += (_, _) => HostBox.Focus(NavigationMethod.Unspecified);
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
                (owner ? LawBox : PermissionBox).Focus(HowFocusMoves());
                return;
            case StartDecision.NeedHostname:
                StatusText.Text = ConsentFlow.HostnameMissingMessage;
                HostBox.Focus(HowFocusMoves());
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
        // The result for the status line. It is written only after focus moves (ShowResultAfterFocus),
        // because Avalonia announces the live region when its text changes.
        string result = "The check did not finish. Confirm the hostname is public, that you have permission, and try again.";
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
            result = SummaryBody.Text;
            CopyButton.IsEnabled = true;
            SaveButton.IsEnabled = true;
        }
        catch (OperationCanceledException)
        {
            outcome = RunOutcome.Stopped;
            result = "The check was stopped. Nothing further was requested from the hostname.";
        }
        catch (CheckException ex)
        {
            outcome = ConsentFlow.OutcomeForRefusal(host);
            result = ex.Message;
        }
        catch (Exception)
        {
            outcome = RunOutcome.Failed;
            result = "The check did not finish. Confirm the hostname is public, that you have permission, and try again.";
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
            }
            // The note fits what happened: cleared, or kept after a refused hostname.
            ConsentNote.Text = ConsentFlow.NoteAfterCheck(outcome);
            UpdateRunEnabled();
            // Stop this check is now hidden: move focus to the next step, then write the result so
            // it is announced after the focused control, as in the Windows and phone apps.
            MoveFocus(ConsentFlow.FocusAfterCheck(outcome));
            ShowResultAfterFocus(result);
        }
    }

    /// <summary>
    /// Writes the result to the status line after focus has moved. Background priority runs after
    /// the focus retry in MoveFocus (Loaded), so the live region changes last. Skipped if a new
    /// check has already started.
    /// </summary>
    private void ShowResultAfterFocus(string result)
    {
        Avalonia.Threading.Dispatcher.UIThread.Post(() =>
        {
            if (_runCts is null) StatusText.Text = result;
        }, Avalonia.Threading.DispatcherPriority.Background);
    }

    /// <summary>Tab after a key press (the focus ring shows), Pointer after a click (it does not).</summary>
    private NavigationMethod HowFocusMoves() => _keyboardLast ? NavigationMethod.Tab : NavigationMethod.Pointer;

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
        var how = HowFocusMoves();
        if (element.Focus(how)) return;
        Avalonia.Threading.Dispatcher.UIThread.Post(() =>
        {
            if (element.IsEffectivelyVisible && element.IsEffectivelyEnabled) element.Focus(how);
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

    private void About_Click(object? sender, RoutedEventArgs e) =>
        ShowText("About Rampart", SiteCheck.Core.AboutInfo.Text(System.Reflection.CustomAttributeExtensions
            .GetCustomAttribute<System.Reflection.AssemblyInformationalVersionAttribute>(typeof(MainWindow).Assembly)?.InformationalVersion), sender as Control);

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
            Padding = new Thickness(20)
        };
        // Resource references, not copies, so high contrast (ContrastPalette) reaches this window live.
        box.Bind(TextBox.BackgroundProperty, box.GetResourceObservable("Navy900Brush"));
        box.Bind(TextBox.ForegroundProperty, box.GetResourceObservable("TextBrush"));
        var window = new Window
        {
            Title = title,
            Width = 760,
            Height = 640,
            Content = box,
            WindowStartupLocation = WindowStartupLocation.CenterOwner
        };
        // Screen readers name the read-only text by the window title, as in the Windows app.
        window.Bind(Window.BackgroundProperty, window.GetResourceObservable("NavyBrush"));
        AutomationProperties.SetName(window, title);
        AutomationProperties.SetName(box, title);
        window.KeyDown += (_, e) =>
        {
            if (e.Key != Key.Escape) return;
            e.Handled = true;
            window.Close();
        };
        window.Closed += (_, _) => opener?.Focus(HowFocusMoves());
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
                lines.Add(new FixLineView
                {
                    Text = line.Text,
                    Copy = line.Copy ?? "",
                    CopyName = FindingGuide.CopyName(f.Title, number, line, card),
                    CopyHelp = FindingGuide.CopyHelp(line),
                    HasCopy = !string.IsNullOrWhiteSpace(line.Copy)
                });
            }
        }

        return new FindingView
        {
            Title = f.Title,
            State = ReportText.StateLabel(f.State),
            // Label colour by state class (App.axaml TextBlock.state), so a theme change reaches it live.
            IsPresent = f.State == FindingState.Present,
            IsAttention = f.State is FindingState.NotFound or FindingState.Attention,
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
    /// <summary>Accessible name of this line's Copy button (FindingGuide.CopyName); the visible label stays "Copy".</summary>
    public string CopyName { get; set; } = "";
    /// <summary>Accessible help text of this line's Copy button (FindingGuide.CopyHelp).</summary>
    public string CopyHelp { get; set; } = "";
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
    public bool IsPresent { get; set; }
    public bool IsAttention { get; set; }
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
