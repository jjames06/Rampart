// CODEMAP FILE: tests/SiteCheck.UiTests/Pixels.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.6
// Role: Reads what is really drawn on screen: WCAG contrast between drawn colours inside a control, and whether a focus ring is drawn just outside a control's edges.
// Called by: KeyboardTests (focus visible), ContrastThemeUiTests (every control still shows).
// Calls: FlaUI Capture (a screenshot of a screen rectangle).
// Invariants: Pure pixel reading. Bounds are physical pixels (the test process is per-monitor DPI aware, Setup.DpiAware).
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.
using System.Drawing;
using FlaUI.Core.AutomationElements;
using FlaUI.Core.Capturing;

namespace SiteCheck.UiTests;

public static class Pixels
{
    /// <summary>WCAG 2.2 relative luminance of an sRGB colour.</summary>
    public static double Luminance(Color c)
    {
        static double Channel(int v)
        {
            var s = v / 255.0;
            return s <= 0.04045 ? s / 12.92 : Math.Pow((s + 0.055) / 1.055, 2.4);
        }
        return 0.2126 * Channel(c.R) + 0.7152 * Channel(c.G) + 0.0722 * Channel(c.B);
    }

    /// <summary>WCAG 2.2 contrast ratio, 1 to 21.</summary>
    public static double Contrast(Color a, Color b)
    {
        var (la, lb) = (Luminance(a), Luminance(b));
        return (Math.Max(la, lb) + 0.05) / (Math.Min(la, lb) + 0.05);
    }

    /// <summary>
    /// What a control draws: its background (the most common colour in its bounds) and the strongest contrast
    /// of any colour drawn on at least <paramref name="minPixels"/> pixels against that background.
    /// A control whose text, border and glyph all vanished into the background scores close to 1.
    /// </summary>
    /// <param name="ignore">Screen pixels to leave out, such as the area where another control's focus ring is drawn.</param>
    public static (Color Background, double Contrast) DrawnContrast(Rectangle bounds, int minPixels = 6, Rectangle? ignore = null)
    {
        using var shot = Capture.Rectangle(bounds);
        var bmp = shot.Bitmap;
        var counts = new Dictionary<int, int>();
        for (var y = 0; y < bmp.Height; y++)
            for (var x = 0; x < bmp.Width; x++)
            {
                if (ignore is { } skip && skip.Contains(bounds.Left + x, bounds.Top + y)) continue;
                var argb = bmp.GetPixel(x, y).ToArgb();
                counts[argb] = counts.GetValueOrDefault(argb) + 1;
            }
        if (counts.Count == 0) return (Color.Empty, 1.0);
        var background = Color.FromArgb(counts.MaxBy(kv => kv.Value).Key);
        var best = counts.Where(kv => kv.Value >= minPixels)
            .Select(kv => Contrast(background, Color.FromArgb(kv.Key)))
            .DefaultIfEmpty(1.0)
            .Max();
        return (background, best);
    }

    /// <summary>
    /// Where a Rampart check box or radio button draws its box or circle: App.xaml docks a 20 x 20 border at the
    /// left of the control, 2 px down from its top, with the label text starting 12 px to its right.
    /// </summary>
    public static Rectangle GlyphSquare(Rectangle control, double scale)
    {
        int size = (int)Math.Round(20 * scale), down = (int)Math.Round(2 * scale);
        return new Rectangle(control.Left, control.Top + down, size, size);
    }

    /// <summary>
    /// WCAG 1.4.11 for a check box or radio button: the strongest colour drawn inside the glyph square (on at
    /// least <paramref name="minPixels"/> pixels) against the colour just outside it (the most common colour in a
    /// band 3 px wide around the square). The label text is never sampled, so text cannot make a lost box pass.
    /// </summary>
    public static (Color Outside, double Contrast) GlyphContrast(Rectangle glyph, double scale, int minPixels = 6, Rectangle? ignore = null)
    {
        var band = (int)Math.Ceiling(3 * scale);
        var outer = Rectangle.Inflate(glyph, band, band);
        using var shot = Capture.Rectangle(outer);
        var bmp = shot.Bitmap;
        var inside = new Dictionary<int, int>();
        var around = new Dictionary<int, int>();
        for (var y = 0; y < bmp.Height; y++)
            for (var x = 0; x < bmp.Width; x++)
            {
                int sx = outer.Left + x, sy = outer.Top + y;
                if (ignore is { } skip && skip.Contains(sx, sy)) continue;
                var argb = bmp.GetPixel(x, y).ToArgb();
                var into = glyph.Contains(sx, sy) ? inside : around;
                into[argb] = into.GetValueOrDefault(argb) + 1;
            }
        if (inside.Count == 0 || around.Count == 0) return (Color.Empty, 1.0);
        var outside = Color.FromArgb(around.MaxBy(kv => kv.Value).Key);
        var best = inside.Where(kv => kv.Value >= minPixels)
            .Select(kv => Contrast(outside, Color.FromArgb(kv.Key)))
            .DefaultIfEmpty(1.0)
            .Max();
        return (outside, best);
    }

    /// <summary>
    /// The share (0 to 1) of short lines, crossing the four straight edges just outside a control, that meet a
    /// drawn line with at least 3:1 contrast against the colour further out. Rampart's focus ring is a 2 px
    /// line 4 px outside the control (App.xaml KeyboardFocusRing), so a focused control scores close to 1 and an
    /// unfocused one close to 0. The corners are skipped because the ring is rounded there.
    /// </summary>
    public static double RingCoverage(AutomationElement element, double scale)
    {
        var b = element.BoundingRectangle;
        var reach = (int)Math.Ceiling(9 * scale);
        var outer = Rectangle.FromLTRB(b.Left - reach, b.Top - reach, b.Right + reach, b.Bottom + reach);
        using var shot = Capture.Rectangle(outer);
        var bmp = shot.Bitmap;
        int ox = b.Left - outer.Left, oy = b.Top - outer.Top;
        int w = b.Width, h = b.Height;
        var lines = 0;
        var hits = 0;

        bool Line(Func<int, (int X, int Y)> at)
        {
            // Step 0 is the background (the farthest pixel out); steps 1 to reach-1 move inward to the edge.
            var (bx, by) = at(0);
            if (!Inside(bmp, bx, by)) return false;
            var background = bmp.GetPixel(bx, by);
            for (var step = 1; step < reach; step++)
            {
                var (x, y) = at(step);
                if (!Inside(bmp, x, y)) continue;
                if (Contrast(background, bmp.GetPixel(x, y)) >= 3.0) return true;
            }
            return false;
        }

        void Side(int length, Func<int, Func<int, (int X, int Y)>> lineAt)
        {
            if (length < 8) return;
            for (var i = length / 4; i < length * 3 / 4; i += Math.Max(1, length / 40))
            {
                lines++;
                if (Line(lineAt(i))) hits++;
            }
        }

        Side(w, i => s => (ox + i, oy - reach + s));          // top: from above, moving down to the edge
        Side(w, i => s => (ox + i, oy + h - 1 + reach - s));  // bottom: from below, moving up
        Side(h, i => s => (ox - reach + s, oy + i));          // left: from the left, moving right
        Side(h, i => s => (ox + w - 1 + reach - s, oy + i));  // right: from the right, moving left
        return lines == 0 ? 0 : (double)hits / lines;
    }

    private static bool Inside(Bitmap bmp, int x, int y) => x >= 0 && y >= 0 && x < bmp.Width && y < bmp.Height;

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern uint GetDpiForWindow(IntPtr hwnd);

    /// <summary>Display scale of the window (1.0 at 100 percent).</summary>
    public static double Scale(AutomationElement window)
    {
        var hwnd = window.Properties.NativeWindowHandle.ValueOrDefault;
        var dpi = hwnd == IntPtr.Zero ? 96u : GetDpiForWindow(hwnd);
        return dpi == 0 ? 1.0 : dpi / 96.0;
    }
}
