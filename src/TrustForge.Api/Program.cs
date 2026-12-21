using System.Text.RegularExpressions;

var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
app.MapGet("/", () => Results.Ok(new { product = "TrustForge AI", version = "0.1.0", mode = "deterministic scanner (AI not connected)" }));
app.MapGet("/health", () => Results.Ok(new { status = "healthy" }));
app.MapPost("/api/analyze", (AnalyzeRequest request) =>
{
    if (string.IsNullOrWhiteSpace(request.Code)) return Results.BadRequest(new { error = "Code is required." });
    if (request.Code.Length > 100_000) return Results.BadRequest(new { error = "Maximum 100,000 characters." });
    var findings = new List<Finding>();
    var rules = new (string Id, string Pattern, string Severity, string Message)[]
    {
        ("TF001", @"\basync\s+void\b", "warning", "Avoid async void except event handlers; prefer Task."),
        ("TF002", @"\bThread\.Sleep\s*\(", "warning", "Blocking sleep detected; consider Task.Delay in asynchronous code."),
        ("TF003", @"\bcatch\s*\([^)]*\)\s*\{\s*\}", "warning", "Empty catch block may hide errors."),
        ("TF004", @"\bnew\s+HttpClient\s*\(", "info", "Review HttpClient lifetime; consider IHttpClientFactory."),
        ("TF005", @"\b\.Result\b|\b\.Wait\s*\(", "warning", "Potential sync-over-async; review for deadlocks/blocking.")
    };
    foreach (var rule in rules)
    {
        foreach (Match match in Regex.Matches(request.Code, rule.Pattern, RegexOptions.None, TimeSpan.FromMilliseconds(100)))
        {
            var line = request.Code[..match.Index].Count(c => c == '\n') + 1;
            findings.Add(new Finding(rule.Id, rule.Severity, line, rule.Message));
        }
    }
    return Results.Ok(new AnalysisReport("heuristic", false, findings.Count, findings,
        "These are heuristic signals, not proven bugs. No code was executed, built or tested."));
});
app.Run();

public record AnalyzeRequest(string Code);
public record Finding(string RuleId, string Severity, int Line, string Message);
public record AnalysisReport(string Engine, bool Verified, int FindingCount, List<Finding> Findings, string Limitations);
