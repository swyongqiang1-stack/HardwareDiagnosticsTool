// GPL-3.0
#nullable enable
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace HardwareDiagnosticsTool;

internal static partial class Program
{
    // Build a portable evidence section separately from the full local JSON.
    // Do not export raw XML, dump contents, full paths or unfiltered error strings.
    sealed class ShareData
    {
        public readonly List<string> Machine = new();
        public readonly List<string> Checks = new();
        public readonly List<string> Events = new();
        public DateTime? Oldest;
        public int WheaCount, MemoryCount, Stops;
        public bool DebuggerRequested;

        static readonly Dictionary<string, string> Fields = new()
        {
            ["OS"] = "Caption Version BuildNumber Boot UptimeHours",
            ["PC"] = "Manufacturer Model TotalPhysicalMemory",
            ["Board"] = "Manufacturer Product",
            ["BIOS"] = "SMBIOSBIOSVersion Release",
            ["CPU"] = "Name NumberOfCores NumberOfLogicalProcessors",
            ["RAM"] = "DeviceLocator Manufacturer PartNumber Capacity ConfiguredClockSpeed Speed",
            ["Slots"] = "MemoryDevices",
            ["GPU"] = "Name DriverVersion ConfigManagerErrorCode",
            ["Driver"] = "DeviceName DriverVersion DriverProviderName InfName",
            ["Drive"] = "Index Model Size FirmwareRevision Status",
            ["Disk"] = "Id Number Name Bus Health Size Firmware ForId Temperature PowerOnHours Wear ReadErrorsUncorrected WriteErrorsUncorrected",
            ["Battery"] = "Design Full",
            ["PCI"] = "Name ConfigManagerErrorCode"
        };

        public void Inventory(string? key, JsonElement data)
        {
            if (key is "Empty" or "Error")
            {
                string source = data.ToString().Split(' ', 2)[0];
                if (Fields.ContainsKey(source) || source is "Counters" or "Predict" or "ATA" or "NVMe")
                    Checks.Add(source + "=" + (key == "Empty" ? "no-data" : "unavailable"));
                return;
            }
            if (key == null || data.ValueKind != JsonValueKind.Object || !Fields.TryGetValue(key, out var fields)) return;
            if (key == "PCI" && (!data.TryGetProperty("ConfigManagerErrorCode", out var status) || !(Num(status.ToString()) > 0))) return;
            var values = new List<string>();
            foreach (string field in fields.Split(' '))
            {
                if (!data.TryGetProperty(field, out var value) || value.ValueKind is JsonValueKind.Null or JsonValueKind.Object or JsonValueKind.Array) continue;
                // The OS build and version are independent of the Windows UI language.
                string text = ShareValue(value.ToString());
                if (text.Length > 0) values.Add(field + "=" + text);
            }
            if (values.Count > 0) Machine.Add(key + " | " + string.Join("; ", values));
        }

        public void Collect(List<Ev> recent)
        {
            WheaCount = recent.Count(e => e.Is(WH));
            MemoryCount = recent.Count(e => e.Is(MEM));
            Stops = recent.Count(e => Kind(e) == "系统错误报告");
            var groups = recent.Where(e => !e.Is(KP, 41) && !e.Is(EL, 6008) && !e.Is(KG, 12, 13) &&
                !e.Is(EL, 6006) && !e.Is("User32", 1074))
                .GroupBy(e => (e.Provider, e.Id)).OrderByDescending(g => g.Last().At);
            foreach (var g in groups)
            {
                bool app = g.First().Is("Application Error", 1000);
                bool limit = g.First().Is("Microsoft-Windows-Kernel-Processor-Power", 37);
                int cap = app ? 3 : limit ? 2 : 5;
                var lines = g.TakeLast(cap).Reverse().Select(EventLine).ToList();
                if (g.Count() > cap)
                    lines.Add($"  ... {g.Count() - cap} earlier | first={Time(g.First().At)}");
                if (app)
                {
                    var byName = g.GroupBy(AppName).OrderByDescending(a => a.Count()).Take(8);
                    lines.Add("  apps=" + string.Join(", ", byName.Select(a => a.Key + " x" + a.Count())));
                }
                Events.Add($"{g.Key.Provider}/{g.Key.Id} x{g.Count()}\n  " + string.Join("\n  ", lines));
            }
        }
    }

    static string ShareValue(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return "";
        string v = Clean(s);
        if (Regex.IsMatch(v, @"(?i)(?:[a-z]:[\\/]|\\\\|://|@|/home/|/users/|[\u202a-\u202e\u2066-\u2069])")) return "[omitted]";
        return v[..Math.Min(v.Length, 120)];
    }

    static string AppName(Ev e)
    {
        var raw = e.Get("AppName") ?? e.Get("#0") ?? "";
        var file = raw.Split('\\', '/').Last();
        return Regex.IsMatch(file, @"^[\w .()+-]{1,90}\.exe$", RegexOptions.IgnoreCase) ? file : "?";
    }

    static string EventLine(Ev e)
    {
        var fields = new List<string>();
        void Numbers(params string[] names)
        {
            foreach (var name in names)
            {
                string? value = e.Get(name);
                if (value != null && (Num(value) != null || bool.TryParse(value, out _))) fields.Add(name + "=" + value);
            }
        }
        if (e.Is(KP, 41) || Kind(e) == "系统错误报告")
        {
            var stop = Stop(e);
            var code = e.Is(KP, 41) ? Num(e.Get("BugcheckCode")) : stop.Code;
            fields.Add("BugcheckCode=" + Hex(code));
            if (stop.Code.HasValue) fields.Add("P1-P4=" + string.Join(",", stop.Params.Select(Hex)));
            if (e.Is(KP, 41))
            {
                fields.Add("PowerButtonTimestamp=" + (Num(e.Get("PowerButtonTimestamp"))?.ToString(Inv) ?? "?"));
                Numbers("SleepInProgress", "ConnectedStandbyInProgress", "LongPowerButtonPressDetected", "BootAppStatus");
            }
        }
        if (e.Is(WH))
        {
            string severity = Corrected(e) ? "corrected" : Severe(e) ? "serious" : "unknown";
            fields.Add("severity=" + severity);
            Numbers("ErrorSource", "ErrorType", "ApicId", "MCABank", "MciStat", "Bus", "Device", "Function", "VendorID", "DeviceID");
            if (e.Get("CPER") is string c)
            {
                var sections = new List<string>();
                if (c.Contains("PCIe")) sections.Add("PCIe");
                if (c.Contains("处理器")) sections.Add("processor");
                if (c.Contains("内存")) sections.Add("memory");
                if (sections.Count > 0) fields.Add("CPER=" + string.Join(",", sections));
            }
        }
        if (e.Is(MEM))
        {
            fields.Add("test=" + (Memory(e) switch { "检测失败" => "fail", "该次通过" => "pass", "字段冲突" => "conflict", _ => "unknown" }));
            Numbers("NumBadPages", "BadPages");
        }
        if (e.Is(KP, 86))
        {
            if (Shutdown(e) is DateTime t) fields.Add("ShutdownTime=" + Time(t));
            fields.Add("thermalConfirmed=" + VerifiedThermal(e));
        }
        if (Kind(e) is "存储" or "文件系统")
        {
            Numbers("DiskNumber", "Status", "SrbStatus", "ScsiStatus");
            string device = e.Get("DeviceName") ?? e.Get("VolumeName") ?? e.Get("#0") ?? "";
            if (Regex.IsMatch(device, @"^\\Device\\(?:Harddisk(?:Volume)?\d+(?:\\DR\d+)?|RaidPort\d+|ScsiPort\d+)$", RegexOptions.IgnoreCase))
                fields.Add("device=" + device);
        }
        if (e.Is("Application Error", 1000)) fields.Add("app=" + AppName(e));
        if (e.Is("Microsoft-Windows-Kernel-Processor-Power", 37)) Numbers("Number", "Group", "CapDurationInSeconds");
        return $"{Time(e.At)} {e.Ref}" + (fields.Count > 0 ? " " + string.Join(" ", fields) : "");
    }

    static string Appendix(Report r, bool english)
    {
        string L(string zh, string en) => english ? en : zh;
        var s = new StringBuilder();
        var data = r.Share;
        void Line(string v) => s.AppendLine(v);
        void Section(string zh, string en) { s.AppendLine(); Line("[" + L(zh, en) + "]"); }
        void Rows(IEnumerable<string> values, int cap)
        {
            var lines = values.ToList();
            foreach (var v in lines.Take(cap)) Line(v);
            if (lines.Count > cap) Line(L($"另有 {lines.Count - cap} 项未列出。", $"{lines.Count - cap} additional entries omitted."));
        }
        Line("HardwareDiagnosticsTool 2.2 | " + Time(r.Since) + " — " + Time(r.Until));
        Line(L("以下是本机检测数据。请区分已确认的问题、推测和缺失的证据。", "Local diagnostic data. Separate confirmed issues, hypotheses and missing evidence."));
        Line(L("权限", "Access") + "=" + (r.Seen.Admin switch { true => "admin", false => "standard", _ => "?" }) +
            $" | logRead={(r.Seen.LogsLimited ? "partial" : "no reported read error")} | gaps={r.Gaps.Count}");
        if (data.Oldest is DateTime oldest) Line("System oldest=" + Time(oldest));
        Line($"incidents={r.Incidents.Count} | WHEA={data.WheaCount} | MemoryDiagnostics={data.MemoryCount} | WER/BugCheck={data.Stops} | dumpsRead={r.Dumps.Count}");
        Line(L("计数只包含成功读取的记录。内存测试记录为 0 不代表测试通过。", "Counts cover readable records only. Zero memory test records does not mean a passed test."));
        Line($"EventLog/6008={r.Counts.GetValueOrDefault("异常关机")} | Kernel-Power/41={r.Counts.GetValueOrDefault("异常重启")} | CPU limits={r.Seen.CpuLimits} | app errors={r.Seen.AppErrors} | storage={r.Seen.DriveEvents} | NTFS={r.Seen.FileErrors}");
        if (r.Days >= 7) Line($"incidents logged within 7 days={r.Incidents.Count(x => x.Logged >= r.Until.AddDays(-7))}");
        Section("设备、驱动与硬盘健康数据", "Hardware, drivers and drive health");
        if (data.Machine.Count == 0) Line(L("无可用设备数据", "No device readings available"));
        else
        {
            Line(L("容量单位为字节，硬盘计数为累计值。", "Sizes are in bytes. Drive counters are cumulative."));
            Rows(data.Machine.OrderBy(x => x.StartsWith("Driver |", StringComparison.Ordinal) ? 1 : 0), 45);
        }
        Section("异常时间线（最新在前）", "Incidents, newest first");
        if (r.Incidents.Count == 0) Line(L("未找到匹配记录", "No matching records"));
        int index = 0;
        foreach (var x in r.Incidents.Take(8))
        {
            string when = x.EstimatedShutdown.HasValue ? Time(x.EstimatedShutdown.Value) : "?";
            Line($"#{++index} {x.EventKind} | " + L("估计关机", "estimated shutdown") + "=" + when + " | " + L("首条记录", "first logged") + "=" + Time(x.Logged));
            if (x.SleepTransition) Line("  sleepTransition=true");
            if (x.EstimatedShutdown.HasValue)
            {
                Line($"  prior30min.matched={x.PriorCount} shown={x.PriorSample.Length}");
                foreach (var v in x.PriorSample) Line("  < " + v);
            }
            foreach (var v in x.SourceSample) Line("  > " + v);
            if (x.SourceCount > x.SourceSample.Length) Line($"  sources shown={x.SourceSample.Length}/{x.SourceCount}");
        }
        if (r.Incidents.Count > 8) Line(L("仅列出最近 8 组。", "Only the latest eight groups are shown."));
        Section("相关事件（按来源和编号汇总，附近期样本）", "Related events by provider and ID, with recent samples");
        if (data.Events.Count == 0) Line(L("未找到其他匹配记录", "No other matching records"));
        else Rows(data.Events, 30);
        Section("故障文件及未能检查的项目", "Crash files and coverage limits");
        Line($"CDB requested={data.DebuggerRequested} | accessDenied={r.Seen.Restricted}");
        Rows(r.Dumps.Take(100).Select(d =>
        {
            var debug = d.Debug.Where(l => Regex.IsMatch(l, @"^(?:IMAGE_NAME|MODULE_NAME|PROCESS_NAME|FAILURE_BUCKET_ID):\s+[\w.!\-+]{1,120}$"));
            return $"{Time(d.Written)} modified | {(d.File.Contains("LiveKernelReports", StringComparison.OrdinalIgnoreCase) ? "LiveKernelReports" : "Dump")} | code={Hex(d.Code)} P1-P4={string.Join(",", d.Args.Select(a => Hex(a)))} " + string.Join(" ", debug);
        }), 5);
        Rows(data.Checks.Distinct(), 25);
        if (r.Gaps.Count > 0) Line(L("部分检查不完整，具体错误见本地 report.json。", "Some checks were incomplete. Local report.json contains the full error details."));
        Line(L("未直接测试内存、主板或供电。时间相近不能单独证明因果。", "No direct RAM, motherboard or power test. Timing alone does not establish causation."));
        return s.ToString().TrimEnd();
    }
}

