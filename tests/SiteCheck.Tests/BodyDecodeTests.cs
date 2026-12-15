// CODEMAP FILE: tests/SiteCheck.Tests/BodyDecodeTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.4
// Role: Locks body decoding: one leading UTF-8 byte-order mark is dropped, so a Notepad-saved security.txt is read correctly, an HTML soft 404 with a BOM is not mistaken for a leaked file, and a real leaked file with a BOM is still flagged.
// Called by: dotnet test.
// Calls: Checker.DecodeBody, Checker.PublicFileFinding, ExposedSurface.LooksLeaked.
// Invariants: No network.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

using System.Text;
using SiteCheck.Core;

namespace SiteCheck.Tests;

public class BodyDecodeTests
{
    private static string Decode(string text)
    {
        var bytes = new byte[] { 0xEF, 0xBB, 0xBF }.Concat(Encoding.UTF8.GetBytes(text)).ToArray();
        return Checker.DecodeBody(bytes, bytes.Length);
    }

    [Fact]
    public void A_security_txt_saved_with_a_byte_order_mark_is_present()
    {
        var body = Decode("Contact: mailto:security@example.com\r\nExpires: 2027-12-31T00:00:00Z\r\n");
        var f = Checker.PublicFileFinding("security.txt", new Checker.HttpResult(200, new Dictionary<string, string>(), "Read /x", body), "m");
        Assert.Equal(FindingState.Present, f.State);
    }

    [Fact]
    public void An_html_not_found_page_with_a_byte_order_mark_is_not_a_leak()
    {
        var body = Decode("<!DOCTYPE html><html><head><title>Not found</title></head><body><h1>404</h1></body></html>");
        Assert.False(ExposedSurface.LooksLeaked(new FileHit("/.env", 200, body)));
    }

    [Fact]
    public void A_leaked_file_with_a_byte_order_mark_is_still_flagged()
    {
        var body = Decode("DB_PASSWORD=example\nAPP_KEY=base64:abc\n");
        Assert.True(ExposedSurface.LooksLeaked(new FileHit("/.env", 200, body)));
    }

    [Fact]
    public void Only_one_leading_byte_order_mark_is_dropped()
    {
        Assert.Equal("\uFEFFx", Decode("\uFEFFx"));
        Assert.Equal("a\uFEFFb", Checker.DecodeBody(Encoding.UTF8.GetBytes("a\uFEFFb"), Encoding.UTF8.GetByteCount("a\uFEFFb")));
    }
}