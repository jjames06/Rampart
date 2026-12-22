// CODEMAP FILE: tests/SiteCheck.Tests/FocusAndDialogTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.6
// Role: Locks keyboard focus around a check (WCAG 2.4.3 focus order, 2.4.7 focus visible): focus moves to Stop this check when a check starts and to the next step when it ends; the missing-box message is shown and announced once; the About, Lawful use and Licence text windows close on Escape and give focus back to the button that opened them.
// Called by: dotnet test.
// Calls: ConsentFlow. Reads the three shell code-behind files as text.
// Invariants: No network. A shell that loses one of these rules fails here before it reaches a person using a keyboard or a screen reader.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

using SiteCheck.Core;

namespace SiteCheck.Tests;

public class FocusAndDialogTests
{
    private const string Wpf = "src/SiteCheck.App/MainWindow.xaml.cs";
    private const string Avalonia = "src/SiteCheck.Desktop/MainWindow.axaml.cs";
    private const string Maui = "src/SiteCheck.Maui/MainPage.xaml.cs";

    private static string Read(string file)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "SiteCheck.sln"))) dir = dir.Parent;
        Assert.NotNull(dir);
        return File.ReadAllText(Path.Combine(dir!.FullName, file));
    }

    /// <summary>The text of a method body, from its signature to the next method at the same indent.</summary>
    private static string Method(string code, string signature)
    {
        var at = code.IndexOf(signature, StringComparison.Ordinal);
        Assert.True(at >= 0, signature + " not found");
        var end = code.IndexOf("\n    private ", at + signature.Length, StringComparison.Ordinal);
        return end < 0 ? code[at..] : code[at..end];
    }

    [Fact]
    public void Focus_moves_to_Stop_this_check_when_a_check_starts()
    {
        // The focused control (Check this hostname, a box or the hostname box) is disabled when a
        // check starts. Without a move, focus falls to an unnamed pane.
        Assert.Equal(FocusTarget.StopButton, ConsentFlow.FocusWhenCheckStarts);
    }

    [Theory]
    [InlineData(RunOutcome.Finished, FocusTarget.FirstPermissionBox)]
    [InlineData(RunOutcome.Stopped, FocusTarget.FirstPermissionBox)]
    [InlineData(RunOutcome.Failed, FocusTarget.FirstPermissionBox)]
    [InlineData(RunOutcome.HostnameRefused, FocusTarget.HostnameBox)]
    public void Focus_moves_to_the_next_step_when_a_check_ends(RunOutcome outcome, FocusTarget expected)
    {
        // The boxes clear after every check that started, so ticking the first box is the next step.
        // A refused hostname started nothing and kept the boxes, so fixing the hostname is the next step.
        Assert.Equal(expected, ConsentFlow.FocusAfterCheck(outcome));
    }

    [Theory]
    [InlineData(Wpf)]
    [InlineData(Avalonia)]
    [InlineData(Maui)]
    public void Every_shell_moves_focus_when_a_check_starts_and_ends(string file)
    {
        var code = Read(file);
        Assert.Contains("ConsentFlow.FocusWhenCheckStarts", code, StringComparison.Ordinal);
        Assert.Contains("ConsentFlow.FocusAfterCheck(outcome)", code, StringComparison.Ordinal);
        Assert.Contains("FocusTarget.StopButton => CancelButton", code, StringComparison.Ordinal);
        Assert.Contains("FocusTarget.FirstPermissionBox => PermissionBox", code, StringComparison.Ordinal);
    }

    [Fact]
    public void Windows_status_is_announced_after_focus_moves_at_the_end_of_a_check()
    {
        // Focus first, then the live region, so a screen reader reads the field it lands on and
        // still reads the result in the status line.
        var code = Read(Wpf);
        var fin = code.IndexOf("finally", code.IndexOf("private async void Run_Click", StringComparison.Ordinal), StringComparison.Ordinal);
        Assert.True(fin >= 0);
        var block = code[fin..code.IndexOf("private void Cancel_Click", fin, StringComparison.Ordinal)];
        var focus = block.IndexOf("ConsentFlow.FocusAfterCheck(outcome)", StringComparison.Ordinal);
        var announce = block.IndexOf("Announce(StatusText)", StringComparison.Ordinal);
        Assert.True(focus >= 0 && announce > focus, "The status must be announced after focus moves.");
    }

    [Theory]
    [InlineData(Wpf)]
    [InlineData(Avalonia)]
    public void Missing_box_message_is_shown_once(string file)
    {
        // The note beside the boxes says it; the status line repeating it made it show (and read) twice.
        var code = Read(file);
        var start = code.IndexOf("case StartDecision.NeedConsent:", StringComparison.Ordinal);
        var end = code.IndexOf("case StartDecision.NeedHostname:", start, StringComparison.Ordinal);
        Assert.True(start >= 0 && end > start);
        var branch = code[start..end];
        Assert.Contains("ConsentNote.Text = missing", branch, StringComparison.Ordinal);
        Assert.DoesNotContain("StatusText.Text = missing", branch, StringComparison.Ordinal);
        Assert.DoesNotContain("SetStatus(missing)", branch, StringComparison.Ordinal);
    }

    [Fact]
    public void Windows_missing_box_message_is_announced_once()
    {
        var code = Read(Wpf);
        var start = code.IndexOf("case StartDecision.NeedConsent:", StringComparison.Ordinal);
        var branch = code[start..code.IndexOf("case StartDecision.NeedHostname:", start, StringComparison.Ordinal)];
        var count = branch.Split("Announce(").Length - 1;
        Assert.Equal(1, count);
    }

    [Fact]
    public void Windows_text_windows_close_on_Escape_and_return_focus_to_the_opener()
    {
        var body = Method(Read(Wpf), "private void ShowTextWindow(");
        Assert.Contains("Key.Escape", body, StringComparison.Ordinal);
        Assert.Contains("window.Close()", body, StringComparison.Ordinal);
        var shown = body.IndexOf("window.ShowDialog()", StringComparison.Ordinal);
        Assert.True(shown >= 0);
        Assert.Contains("opener", body[shown..], StringComparison.Ordinal);
        Assert.Contains(".Focus()", body[shown..], StringComparison.Ordinal);
        // The window and its text box are named after the title, not after the whole text.
        Assert.Contains("AutomationProperties.SetName(window, title)", body, StringComparison.Ordinal);
    }

    [Fact]
    public void Avalonia_text_windows_close_on_Escape_and_return_focus_to_the_opener()
    {
        var body = Method(Read(Avalonia), "private void ShowText(");
        Assert.Contains("Key.Escape", body, StringComparison.Ordinal);
        Assert.Contains("window.Close()", body, StringComparison.Ordinal);
        Assert.Contains("window.Closed", body, StringComparison.Ordinal);
        Assert.Contains("opener?.Focus(", body, StringComparison.Ordinal);
    }
    private static string FinallyOfRun(string code, string runSignature, string nextMethod)
    {
        var fin = code.IndexOf("finally", code.IndexOf(runSignature, StringComparison.Ordinal), StringComparison.Ordinal);
        Assert.True(fin >= 0);
        return code[fin..code.IndexOf(nextMethod, fin, StringComparison.Ordinal)];
    }

    [Fact]
    public void Windows_note_after_a_check_is_polite_and_comes_after_the_focus_move()
    {
        // UIA Assertive interrupts the screen reader; right after focus moves it can cut off the
        // name of the box that just took focus. After a check the note is not urgent: polite, and
        // raised only after the move. The unticked press keeps assertive (it answers the press).
        var code = Read(Wpf);
        var block = FinallyOfRun(code, "private async void Run_Click", "private UIElement FocusElement");
        var focus = block.IndexOf("ConsentFlow.FocusAfterCheck(outcome)", StringComparison.Ordinal);
        var note = block.IndexOf("Announce(ConsentNote, AutomationLiveSetting.Polite)", StringComparison.Ordinal);
        Assert.True(focus >= 0 && note > focus, "The note must be announced politely after focus moves.");
        Assert.DoesNotContain("AutomationLiveSetting.Assertive", block, StringComparison.Ordinal);
        var start = code.IndexOf("case StartDecision.NeedConsent:", StringComparison.Ordinal);
        var branch = code[start..code.IndexOf("case StartDecision.NeedHostname:", start, StringComparison.Ordinal)];
        Assert.Contains("Announce(ConsentNote, AutomationLiveSetting.Assertive)", branch, StringComparison.Ordinal);
        // Clearing the boxes no longer raises its own announcement before the move.
        var clear = Method(code, "private void ClearConsentForNextCheck(");
        Assert.DoesNotContain("Announce(", clear, StringComparison.Ordinal);
    }

    [Fact]
    public void Avalonia_status_is_set_after_focus_moves_at_the_end_of_a_check()
    {
        // Avalonia announces a live region when its text changes, so the result is written after
        // the focus move (and after the move's retry), as WPF and MAUI announce it after the move.
        var code = Read(Avalonia);
        var block = FinallyOfRun(code, "private async void Run_Click", "private Control FocusElement");
        var focus = block.IndexOf("ConsentFlow.FocusAfterCheck(outcome)", StringComparison.Ordinal);
        var status = block.IndexOf("ShowResultAfterFocus(result)", StringComparison.Ordinal);
        Assert.True(focus >= 0 && status > focus, "The status must be set after focus moves.");
        var show = Method(code, "private void ShowResultAfterFocus(");
        Assert.Contains("DispatcherPriority.Background", show, StringComparison.Ordinal);
        Assert.Contains("StatusText.Text = result", show, StringComparison.Ordinal);
        var run = Method(code, "private async void Run_Click(");
        var tryAt = run.IndexOf("try", StringComparison.Ordinal);
        var finAt = run.IndexOf("finally", StringComparison.Ordinal);
        var body = run[tryAt..finAt];
        Assert.DoesNotContain("StatusText.Text = SummaryBody.Text", body, StringComparison.Ordinal);
        Assert.DoesNotContain("StatusText.Text = ex.Message", body, StringComparison.Ordinal);
    }

    [Fact]
    public void Maui_retries_a_refused_focus_move_after_layout()
    {
        // Stop this check is made visible a moment before focus moves to it; the first Focus()
        // can be refused until layout runs, so it is tried once more, as WPF and Avalonia do.
        var code = Read(Maui);
        var move = Method(code, "private void MoveFocus(");
        Assert.Contains("Dispatcher.Dispatch(", move, StringComparison.Ordinal);
        Assert.Contains("IsVisible", move, StringComparison.Ordinal);
        Assert.Contains("IsEnabled", move, StringComparison.Ordinal);
        Assert.Contains("MoveFocus(ConsentFlow.FocusWhenCheckStarts)", code, StringComparison.Ordinal);
        Assert.Contains("MoveFocus(ConsentFlow.FocusAfterCheck(outcome))", code, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(Wpf)]
    [InlineData(Avalonia)]
    public void Note_beside_the_boxes_after_a_check_fits_the_outcome(string file)
    {
        // After a refused hostname the boxes stay ticked, so "the boxes are cleared after every
        // check" would be wrong next to two ticked boxes.
        Assert.Contains("ConsentNote.Text = ConsentFlow.NoteAfterCheck(outcome)", Read(file), StringComparison.Ordinal);
    }
}
