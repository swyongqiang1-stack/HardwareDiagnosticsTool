// GPL-3.0
#nullable enable
using System;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace HardwareDiagnosticsTool;

internal static partial class Program
{
    static void ReportTests(Action<string, Func<bool>> test)
    {
        var at = new DateTime(2026, 1, 31, 12, 0, 0, DateTimeKind.Utc);
        long id = 0;
        Ev E(string provider, int number, int days) => new(at.AddDays(-days), provider, number, ++id, 2, new(StringComparer.OrdinalIgnoreCase));
        Ev ShutdownEvent(int days)
        {
            var e = E(KP, 41, days);
            e.Data["BugcheckCode"] = "0";
            e.Data["PowerButtonTimestamp"] = "0";
            return e;
        }
        Report Sim(int days, params Ev[] rows)
        {
            var r = new Report { Until = at, Days = days };
            Analyze(rows, r);
            return r;
        }
        var mix = Sim(30, ShutdownEvent(12), E(EL, 6008, 12), ShutdownEvent(17), E(EL, 6008, 17),
            E("disk", 51, 20), E("Ntfs", 55, 23), E("Microsoft-Windows-Kernel-Processor-Power", 37, 5), E("Application Error", 1000, 6));
        mix.Seen.Admin = false;
        mix.Seen.Restricted = true;
        mix.Gap("模拟读取失败 <script>evil</script>");
        var ssd = new byte[512]; ssd[3] = 100; ssd[4] = 10;
        Nvme(ssd, "test", mix);
        var zh = Describe(mix, false);
        var en = Describe(mix, true);
        var files = Exports(mix);
        test("independent localized exports", () => files.Length == 5 && files.Select(x => x.Name).Distinct().Count() == 5 &&
            new[] { "report-zh.txt", "report-en.txt", "report-zh.html", "report-en.html", "report.json" }.All(n => files.Any(x => x.Name == n)));
        test("localized incident count", () => zh.Headline.Contains("2 次异常关机") && en.Headline.Contains("2 unexpected shutdowns"));
        test("no new incidents in seven days", () => zh.Reason.Contains("最近 7 天没有") && en.Reason.Contains("No new incidents"));
        test("short window does not claim a week", () => !Describe(Sim(3, ShutdownEvent(1)), true).Reason.Contains("7 days"));
        test("log coverage limits trend", () =>
        {
            var x = Sim(30, ShutdownEvent(12)); x.Seen.LogsLimited = true; x.Gap("limited");
            return !Describe(x, true).Reason.Contains("7 days");
        });
        test("language isolation", () => !Regex.IsMatch(Html(en) + Plain(en), @"[\u3400-\u9fff]") && Html(en).Contains("lang=\"en\"") && Html(zh).Contains("lang=\"zh-CN\""));
        test("no raw records in summary", () => !Regex.IsMatch(Plain(zh) + Plain(en), "Bugcheck|Kernel-Power|PowerButtonTimestamp|script|CIM"));
        test("JSON retains evidence", () =>
        {
            using var json = JsonDocument.Parse(files.Single(x => x.Name == "report.json").Content);
            return json.RootElement.GetProperty("Incidents").GetArrayLength() == 2 && json.RootElement.GetProperty("Gaps").GetArrayLength() == 1;
        });
        test("storage warning before permissions", () => zh.Actions[0].Contains("备份") && en.Actions[0].Contains("Back up") && en.Actions.Any(x => x.Contains("administrator")));
        test("restrict admin advice", () => { var x = Sim(30); x.Seen.Admin = true; x.Seen.Restricted = true; x.Gap("locked"); return !Plain(Describe(x, true)).Contains("Run as administrator"); });
        test("missing information alone", () => { var x = Sim(30); x.Gap("unavailable"); return Describe(x, true).Tone == Tone.Incomplete; });
        test("CPU limit is not overheating", () => !Plain(Describe(Sim(10, E("Microsoft-Windows-Kernel-Processor-Power", 37, 1)), true)).Contains("overheat"));
        test("app crashes separate from shutdowns", () => { var x = Sim(30, E("Application Error", 1000, 2)); return x.Incidents.Count == 0 && Describe(x, true).Tone == Tone.Review; });
        test("critical error overrides trend", () => { var x = Sim(30, ShutdownEvent(15), E("disk", 7, 1)); return Describe(x, true).Tone == Tone.Urgent && Describe(x, true).Headline.Contains("Back up"); });
        test("healthy reading not applied to unobserved drives", () => !Plain(Describe(Sim(1), true)).Contains("SSD") && Plain(en).Contains("do not confirm"));
        test("missing SSD data does not hide drive warnings", () => { var x = Sim(30, E("disk", 51, 2)); return Describe(x, true).Actions.First().Contains("Back up"); });
        test("technical details folded", () => Html(zh).Contains("<details>") && !Html(en).Contains("<details open"));
        test("every category available in both languages", () => Enum.GetValues<Issue>().All(i =>
        {
            var x = Sim(30); x.Add(i, "复核", "设备", "详情", "建议");
            return Describe(x, false).Tone == Tone.Review && !Regex.IsMatch(Plain(Describe(x, true)), @"[\u3400-\u9fff]");
        }));
        string Data(Report x) => Appendix(x, true);
        test("appendix keeps summary unchanged", () => files.Single(x => x.Name == "report-zh.txt").Content.StartsWith(Plain(zh), StringComparison.Ordinal) &&
             files.Single(x => x.Name == "report-en.txt").Content.StartsWith(Plain(en), StringComparison.Ordinal));
        test("portable copies in both languages", () => files.Where(x => x.Name != "report.json").All(x => x.Content.Contains("BugcheckCode=0x0") && x.Content.Contains("PowerButtonTimestamp=0") && x.Content.Contains("MediaErrors=0")));
        test("clipboard control after scope", () => files.Where(x => x.Name.EndsWith(".html")).All(x => x.Content.IndexOf("id=\"copy\"", StringComparison.Ordinal) > x.Content.IndexOf("</footer>", StringComparison.Ordinal)));
        test("last section contains time window", () => Data(mix).Contains(Time(mix.Since)) && Data(mix).Contains(Time(mix.Until)) && Data(mix).Contains("incidents=2"));
        test("missing is distinct from zero in copy", () => Data(Sim(7, E(KP, 41, 1))).Contains("BugcheckCode=? PowerButtonTimestamp=?"));
        test("stop parameters in copy", () =>
        {
            var e = ShutdownEvent(1); e.Data["BugcheckCode"] = "292"; e.Data["BugcheckParameter1"] = "0x4";
            return Data(Sim(7, e)).Contains("BugcheckCode=0x124 P1-P4=0x4,?,?,?");
        });
        test("disk identifier retained", () =>
        {
            var e = E("disk", 51, 2); e.Data["#0"] = @"\Device\Harddisk1\DR3";
            return Data(Sim(30, e)).Contains(@"device=\Device\Harddisk1\DR3");
        });
        test("WHEA numeric evidence retained", () =>
        {
            var w = E(WH, 17, 1); w.Data["Bus"] = "0x1"; w.Data["ApicId"] = "4";
            return Data(Sim(30, w)).Contains("severity=corrected ApicId=4 Bus=0x1");
        });
        test("no private paths or serial numbers", () =>
        {
            var e = E("Application Error", 1000, 2); e.Data["AppName"] = @"C:\Users\ExampleUser\Demo.exe";
            var x = Sim(30, e); x.Gap("ExampleUser"); x.Dumps.Add(new Dump(@"C:\Users\ExampleUser\crash.dmp", at, "MDMP", null, Array.Empty<ulong>(), new[] { "IMAGE_NAME: C:\\Users\\ExampleUser\\file" }));
            InventoryRow("""{"K":"PC","V":{"Model":"ExampleModel","SerialNumber":"ExampleSerial","Name":"ExampleUser"}}""", x);
            var a = Data(x);
            return a.Contains("app=Demo.exe") && a.Contains("ExampleModel") && !a.Contains("ExampleUser") && !a.Contains("ExampleSerial");
        });
        test("HTML evidence escaped", () =>
        {
            var t = Html(en, "</textarea><script>alert(1)</script>");
            return t.Contains("&lt;/textarea&gt;") && !t.Contains("<script>alert(1)");
        });
        test("event sample cap preserves totals", () =>
        {
            var t = Data(Sim(30, Enumerable.Range(0, 20).Select(i => E("disk", 51, i)).ToArray()));
            return t.Contains("disk/51 x20") && Regex.Matches(t, "disk/51 #").Count == 5;
        });
        test("explicit coverage gaps", () => Data(mix).Contains("gaps=1") && Data(mix).Contains("accessDenied=True") && !Data(mix).Contains("evil"));
        test("missing results distinct from passed test", () => Data(Sim(7)).Contains("MemoryDiagnostics=0") && Data(Sim(7)).Contains("does not mean a passed test"));
        test("both technical sections remain local", () => files.Where(x => x.Name.EndsWith(".html")).All(x => x.Content.Contains("default-src 'none'") && x.Content.Contains("script-src 'sha256-") && !x.Content.Contains("https://")));

    }
}

