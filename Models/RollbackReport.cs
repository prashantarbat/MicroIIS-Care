namespace MicronIISSSLManager.Models;

public sealed class RollbackStep
{
    public string Target { get; init; } = "";

    /// <summary>"Done", "Skipped", or "Failed".</summary>
    public string Status { get; init; } = "";

    public string Detail { get; init; } = "";
}

public sealed class RollbackReport
{
    public string Summary { get; init; } = "";

    public IReadOnlyList<RollbackStep> Steps { get; init; } = Array.Empty<RollbackStep>();

    public bool Succeeded =>
        Steps.Count > 0 &&
        Steps.All(step => !string.Equals(step.Status, "Failed", StringComparison.Ordinal));

    public string Describe() =>
        string.Join(Environment.NewLine, Steps.Select(step => $"[{step.Status}] {step.Target}: {step.Detail}"));
}
