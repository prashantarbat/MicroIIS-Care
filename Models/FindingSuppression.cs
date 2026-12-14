namespace MicronIISSSLManager.Models;

/// <summary>
/// An accepted risk for one finding. The key is the finding category and target, so the same
/// finding is covered after a restart and after discovery runs again. A review date in the past
/// ends the suppression; the finding then returns to the queue.
/// </summary>
public sealed record FindingSuppression(
    string Key,
    string Category,
    string Target,
    string Reason,
    DateTime ReviewUtc,
    DateTime CreatedUtc,
    string CreatedBy);
