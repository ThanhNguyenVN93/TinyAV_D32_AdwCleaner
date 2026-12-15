namespace TinyAV.Core.Models;

public enum Severity { Suspicious = 1, Warning = 2, Critical = 3 }

public enum DetectionKind { Hash, Heuristic, Persistence, Browser, Usb, Yara, Process, Amsi }

public sealed record Detection(
    DetectionKind Kind,
    Severity Severity,
    string Name,
    string Target,
    string? Detail = null,
    string? Sha256 = null);
