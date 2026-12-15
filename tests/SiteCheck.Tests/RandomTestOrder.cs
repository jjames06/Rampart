// CODEMAP FILE: tests/SiteCheck.Tests/RandomTestOrder.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.4
// Role: Runs the test collections and the tests inside each one in a random order on every run, so a test that only passes after another test has run fails instead of hiding. The seed is printed (xunit.runner.json turns on diagnostic messages); set RAMPART_TEST_SEED to that number to repeat the same order.
// Called by: xUnit, through the TestCaseOrderer and TestCollectionOrderer assembly attributes that SiteCheck.Tests.csproj and SiteCheck.App.Tests.csproj add (the Windows app tests link this file).
// Calls: nothing outside xUnit.
// Invariants: No network. Changes only the order, never which tests run. Collections that turn off parallel runs (the "avalonia" collection) still run one test at a time.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.
using Xunit.Abstractions;
using Xunit.Sdk;

namespace SiteCheck.Tests;

/// <summary>A seeded shuffle of test collections and of the tests in each collection.</summary>
public sealed class RandomTestOrder : ITestCaseOrderer, ITestCollectionOrderer
{
    private static readonly Lazy<int> SeedValue = new(() =>
        int.TryParse(Environment.GetEnvironmentVariable("RAMPART_TEST_SEED"), out var s) ? s : Random.Shared.Next());

    private readonly IMessageSink _sink;
    private static int _announced;

    public RandomTestOrder(IMessageSink diagnosticMessageSink) => _sink = diagnosticMessageSink;

    /// <summary>The seed for this run. The same seed gives the same order for the same set of tests.</summary>
    public static int Seed => SeedValue.Value;

    private void Announce()
    {
        if (Interlocked.Exchange(ref _announced, 1) == 0)
            _sink.OnMessage(new DiagnosticMessage($"Random test order seed: {Seed} (set RAMPART_TEST_SEED={Seed} to repeat this order)"));
    }

    public IEnumerable<TTestCase> OrderTestCases<TTestCase>(IEnumerable<TTestCase> testCases) where TTestCase : ITestCase
    {
        Announce();
        // Sort first so the shuffle depends only on the seed and the test names, not on discovery order.
        var list = testCases.OrderBy(t => t.UniqueID, StringComparer.Ordinal).ToList();
        var key = list.Count == 0 ? "" : list[0].TestMethod.TestClass.Class.Name;
        return Shuffle(list, Seed ^ StableHash(key));
    }

    public IEnumerable<ITestCollection> OrderTestCollections(IEnumerable<ITestCollection> testCollections)
    {
        Announce();
        return Shuffle(testCollections.OrderBy(c => c.DisplayName, StringComparer.Ordinal).ToList(), Seed);
    }

    private static List<T> Shuffle<T>(List<T> items, int seed)
    {
        var random = new Random(seed);
        for (var i = items.Count - 1; i > 0; i--)
        {
            var j = random.Next(i + 1);
            (items[i], items[j]) = (items[j], items[i]);
        }
        return items;
    }

    /// <summary>string.GetHashCode changes between processes; this one does not.</summary>
    private static int StableHash(string s)
    {
        unchecked
        {
            var h = (int)2166136261;
            foreach (var c in s) h = (h ^ c) * 16777619;
            return h;
        }
    }
}
