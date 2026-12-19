// CODEMAP FILE: tests/SiteCheck.Tests/MutationGuardTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.5
// Role: Tests added from the mutation testing run (.github/workflows/mutation.yml). Each one kills a planted bug that no other test caught in the safety rules: hostname length, label and suffix rules, the DNS name guard, the private-address parser and its near misses, redirects off, the refused-connection note, the response size cap and the path allowlist.
// Called by: dotnet test; dotnet dotnet-stryker (tests/SiteCheck.Tests/stryker-config.json).
// Calls: Hostname, PrivateIp, Checker.PinnedHandler, Checker.FailureNote, Checker.DecodeBody, Checker.HasUsableAddress; by reflection the private Checker.ReadCappedBodyAsync and Checker.ReadPublicPathAsync (no product change, so the names are checked and a rename fails loudly).
// Invariants: No network. The only address handed to a connecting method is loopback, which the private-address rule refuses before any socket opens.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

using System.Net;
using System.Reflection;
using System.Text;
using SiteCheck.Core;

namespace SiteCheck.Tests;

public class MutationGuardTests
{
    // 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253 characters, the longest name DNS allows.
    private static string NameOfLength253() =>
        new string('a', 63) + "." + new string('b', 63) + "." + new string('c', 63) + "." + new string('d', 57) + ".com";

    [Fact]
    public void Hostname_of_exactly_253_characters_is_accepted_and_254_is_refused()
    {
        var max = NameOfLength253();
        Assert.Equal(253, max.Length);
        Assert.Equal(max, Hostname.Parse(max));

        // 63 + 1 + 63 + 1 + 63 + 1 + 58 + 4: every label is valid, so only the length rule refuses it.
        var over = new string('a', 63) + "." + new string('b', 63) + "." + new string('c', 63) + "." + new string('d', 58) + ".com";
        Assert.Equal(254, over.Length);
        Assert.Null(Hostname.Parse(over));
    }

    [Fact]
    public void Hostname_far_over_253_characters_is_refused_even_with_valid_labels()
    {
        // Nine labels of 40 letters plus .com: every label is valid, the whole name is 372 characters.
        var longName = string.Join(".", Enumerable.Repeat(new string('a', 40), 9)) + ".com";
        Assert.True(longName.Length > 253);
        Assert.Null(Hostname.Parse(longName));
    }

    [Theory]
    [InlineData("exa_mple.com")]
    [InlineData("-example.com")]
    [InlineData("example-.com")]
    [InlineData("www.ex*mple.com")]
    public void Hostname_with_a_bad_label_is_refused(string raw)
    {
        Assert.Null(Hostname.Parse(raw));
    }

    [Fact]
    public void Hostname_allows_ten_labels_and_refuses_eleven()
    {
        var ten = string.Join(".", Enumerable.Range(0, 9).Select(i => "l" + i)) + ".com";
        var eleven = "x." + ten;
        Assert.Equal(ten, Hostname.Parse(ten));
        Assert.Null(Hostname.Parse(eleven));
    }

    [Fact]
    public void Ascii_names_are_not_sent_through_punycode_conversion()
    {
        // Today a plain ASCII name skips the punycode step, so an xn-- label that is not valid
        // punycode is kept as typed (it is still a public DNS name). Sending ASCII names through
        // the conversion would refuse it. This pins today's behaviour; change it on purpose only.
        Assert.Equal("xn--a.com", Hostname.Parse("xn--a.com"));
    }

    [Theory]
    [InlineData("\twww.example.com")]
    [InlineData("www.example.com\n")]
    [InlineData("www.example.com\r\n")]
    public void Hostname_with_a_control_character_at_either_end_is_refused(string raw)
    {
        // Trim would quietly remove these; the control character rule runs first and refuses them.
        Assert.Null(Hostname.Parse(raw));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void Dns_guard_refuses_empty_names(string name)
    {
        Assert.False(Hostname.IsSafeDnsName(name));
    }

    [Fact]
    public void Dns_guard_allows_253_characters_and_refuses_longer_names()
    {
        var apex = new string('a', 63) + "." + new string('b', 63) + "." + new string('c', 63) + "." + new string('d', 50) + ".com";
        var atLimit = "_dmarc." + apex;
        Assert.Equal(253, atLimit.Length);
        Assert.True(Hostname.IsSafeDnsName(atLimit));

        var overLimit = "_dmarc." + NameOfLength253();
        Assert.True(overLimit.Length > 253);
        Assert.NotNull(Hostname.Parse(NameOfLength253()));
        Assert.False(Hostname.IsSafeDnsName(overLimit));
    }

    [Theory]
    [InlineData("bad_sel._bimi.example.com")]
    [InlineData("-sel._bimi.example.com")]
    public void Dns_guard_refuses_a_bad_bimi_selector_on_a_good_apex(string name)
    {
        Assert.NotNull(Hostname.Parse("example.com"));
        Assert.False(Hostname.IsSafeDnsName(name));
    }

    [Theory]
    [InlineData("www.example.com", "example.com")]
    [InlineData("mail.example.com", "mail.example.com")]
    [InlineData("www.com", "www.com")]
    [InlineData("example.com", "example.com")]
    public void Apex_drops_only_a_leading_www_label(string host, string apex)
    {
        Assert.Equal(apex, Hostname.Apex(host));
    }

    [Theory]
    [InlineData("www.example.com", new[] { "www.example.com", "example.com" })]
    [InlineData("mail.example.com", new[] { "mail.example.com" })]
    [InlineData("www.com", new[] { "www.com" })]
    public void Spf_lookup_names_add_the_apex_only_for_www(string host, string[] expected)
    {
        Assert.Equal(expected, Hostname.SpfLookupNames(host));
    }

    [Theory]
    [InlineData("axample.org", "example.org")]
    [InlineData("xexample.org", "example.org")]
    [InlineData("a.b.example.org", "*.example.org")]
    public void Certificate_name_does_not_cover_a_different_host(string host, string certName)
    {
        Assert.False(Hostname.CertificateCoversHost(host, new[] { certName }));
    }

    [Fact]
    public void Certificate_wildcard_covers_a_host_one_label_below_it()
    {
        Assert.True(Hostname.CertificateCoversHost("www.example.org", new[] { "*.example.org" }));
    }

    [Theory]
    [InlineData("100.127.0.1")]
    [InlineData("100.127.255.255")]
    [InlineData("100.64.0.0")]
    public void Every_address_in_shared_address_space_is_blocked(string text)
    {
        Assert.True(PrivateIp.IsBlocked(text));
        Assert.True(PrivateIp.IsBlocked(IPAddress.Parse(text)));
    }

    // Public addresses that share one or two numbers with a blocked range. A rule that checks only
    // one of its numbers would block them, so they must stay allowed.
    [Theory]
    [InlineData("8.254.1.1")]   // second number of 169.254/16
    [InlineData("8.168.1.1")]   // second number of 192.168/16
    [InlineData("8.0.2.1")]     // second and third numbers of 192.0.2/24
    [InlineData("192.1.0.1")]   // first and third numbers of 192.0.0/24
    [InlineData("8.51.100.1")]  // second and third numbers of 198.51.100/24
    [InlineData("8.8.100.8")]   // third number of 198.51.100/24
    [InlineData("8.0.113.1")]   // second and third numbers of 203.0.113/24
    [InlineData("8.8.113.8")]   // third number of 203.0.113/24
    [InlineData("100.128.0.1")] // just past shared address space
    public void Public_addresses_next_to_blocked_ranges_are_allowed(string text)
    {
        Assert.False(PrivateIp.IsBlocked(text));
        Assert.False(PrivateIp.IsBlocked(IPAddress.Parse(text)));
    }

    [Fact]
    public void A_public_address_with_254_second_counts_as_usable_and_link_local_does_not()
    {
        Assert.True(Checker.HasUsableAddress(new[] { IPAddress.Parse("8.254.1.1") }));
        Assert.False(Checker.HasUsableAddress(new[] { IPAddress.Parse("169.254.1.1") }));
    }

    [Theory]
    [InlineData("2606:4700::1.2.3.4")]
    [InlineData("2606:4700:0:0:0:0:1.2.3.4")]
    [InlineData("2606:4700:1:2:3:4::5")]
    [InlineData("2606:4700:ffff:ffff:ffff:ffff:255.255.255.255")]
    [InlineData("2606:4700::")]
    public void Public_ipv6_literals_in_less_common_spellings_are_allowed(string text)
    {
        Assert.False(PrivateIp.IsBlocked(text));
    }

    [Theory]
    // A dotted IPv4 part must end the address. Accepting this would let a malformed literal through.
    [InlineData("2606:4700:1.2.3.4::")]
    // Nine groups.
    [InlineData("2606:4700:1:2:3:4:5:6:7")]
    public void Malformed_ipv6_literals_are_blocked(string text)
    {
        Assert.True(PrivateIp.IsBlocked(text));
    }

    [Theory]
    [InlineData(443)]
    [InlineData(80)]
    public void Pinned_connections_never_follow_redirects(int port)
    {
        using var handler = Checker.PinnedHandler("www.example.com", IPAddress.Parse("93.184.215.14"), port);
        Assert.False(handler.AllowAutoRedirect);
        Assert.Equal(TimeSpan.FromMilliseconds(Checker.TimeoutMs), handler.ConnectTimeout);
    }

    [Fact]
    public void Failure_note_names_the_refusal_only_when_the_address_was_refused()
    {
        var refused = new HttpRequestException("send failed", new CheckException(PrivateIp.RefusedMessage));
        Assert.Equal(PrivateIp.RefusedMessage, Checker.FailureNote(refused, "otherwise"));

        Assert.Equal("otherwise", Checker.FailureNote(new HttpRequestException("timed out"), "otherwise"));
        Assert.Equal("otherwise", Checker.FailureNote(new CheckException("some other stop"), "otherwise"));
    }

    [Fact]
    public void Empty_body_decodes_to_empty_text()
    {
        Assert.Equal("", Checker.DecodeBody(Array.Empty<byte>(), 0));
    }

    private static MethodInfo PrivateChecker(string name, params Type[] parameterTypes)
    {
        var m = typeof(Checker).GetMethod(name, BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static, parameterTypes);
        Assert.True(m is not null, $"Checker.{name}({string.Join(", ", parameterTypes.Select(t => t.Name))}) was not found. It was renamed, removed or its parameters changed; update this test.");
        return m!;
    }

    private static async Task<string> ReadCappedAsync(Stream body, int cap)
    {
        using var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(body) };
        var task = (Task<string>)PrivateChecker("ReadCappedBodyAsync", typeof(HttpResponseMessage), typeof(int), typeof(CancellationToken)).Invoke(null, new object[] { response, cap, CancellationToken.None })!;
        return await task;
    }

    [Fact]
    public async Task Body_larger_than_the_cap_is_cut_at_the_cap()
    {
        Assert.Equal(256 * 1024, Checker.MaxBodyBytes);
        var bytes = Encoding.ASCII.GetBytes(new string('x', Checker.MaxBodyBytes + 50_000));
        var text = await ReadCappedAsync(new MemoryStream(bytes), Checker.MaxBodyBytes);
        Assert.Equal(Checker.MaxBodyBytes, text.Length);
    }

    [Fact]
    public async Task Body_smaller_than_the_cap_is_kept_whole()
    {
        var text = await ReadCappedAsync(new MemoryStream(Encoding.ASCII.GetBytes("hello")), 1024);
        Assert.Equal("hello", text);
    }

    [Fact]
    public async Task Body_that_arrives_in_small_pieces_is_joined_up_to_the_cap()
    {
        var bytes = Encoding.ASCII.GetBytes(string.Concat(Enumerable.Range(0, 400).Select(i => (char)('a' + i % 26))));
        var text = await ReadCappedAsync(new TrickleStream(bytes, 7), 300);
        Assert.Equal(Encoding.ASCII.GetString(bytes, 0, 300), text);
    }

    [Fact]
    public async Task A_path_off_the_allowlist_is_refused_before_any_connection()
    {
        // Loopback: even if the allowlist were skipped, the private-address rule stops the socket.
        var task = (Task<Checker.HttpResult>)PrivateChecker("ReadPublicPathAsync", typeof(string), typeof(IPAddress), typeof(string), typeof(int), typeof(CancellationToken)).Invoke(
            null, new object[] { "www.example.com", IPAddress.Loopback, "/admin", 1024, CancellationToken.None })!;
        var result = await task;
        Assert.Null(result.Status);
        Assert.Equal("That path is not in the allowlist.", result.Note);
    }

    /// <summary>A stream that hands back at most a few bytes per read, like a slow network.</summary>
    private sealed class TrickleStream(byte[] data, int piece) : Stream
    {
        private int _pos;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => data.Length;
        public override long Position { get => _pos; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count)
        {
            var n = Math.Min(Math.Min(piece, count), data.Length - _pos);
            Array.Copy(data, _pos, buffer, offset, n);
            _pos += n;
            return n;
        }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
