using Xunit;

namespace VibeAmbulance.Tests;

/// <summary>Tests that take the single operation lock (OperationTracker) must not run at the same time.</summary>
[CollectionDefinition("Operations")]
public class OperationsCollection;
