// HardwareDiagnosticsTool 2.2 | GPL-3.0 | See ReadableReports.cs for bilingual reports.
// 原项目 .NET 8 + System.Diagnostics.EventLog 8.0.0，无需修改 csproj。
// 默认扫描过去 30 天，报告仅在本机生成。 --help 查看可选参数，--self-test 运行离线测试。
#nullable enable
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Xml.Linq;
using Microsoft.Win32.SafeHandles;

namespace HardwareDiagnosticsTool;

internal static partial class Program
{
    const string KP = "Microsoft-Windows-Kernel-Power", KG = "Microsoft-Windows-Kernel-General",
        WH = "Microsoft-Windows-WHEA-Logger", MEM = "Microsoft-Windows-MemoryDiagnostics-Results",
        WER = "Microsoft-Windows-WER-SystemErrorReporting", EL = "EventLog";
    static readonly CultureInfo Inv = CultureInfo.InvariantCulture;
    static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    static bool Eq(string? a, string? b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
    static string Time(DateTime t) => t.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss zzz", Inv);
    static string Clean(string? s) => string.IsNullOrWhiteSpace(s) ? "未知" :
        string.Concat(s.Trim().Take(350).Select(c => char.IsControl(c) ? ' ' : c));
    static ulong? Num(string? s)
    {
        s = s?.Trim();
        if (string.IsNullOrEmpty(s)) return null;
        bool hex = s.StartsWith("0x", StringComparison.OrdinalIgnoreCase);
        return ulong.TryParse(hex ? s[2..] : s, hex ? NumberStyles.AllowHexSpecifier : NumberStyles.None, Inv, out var n) ? n : null;
    }
    static string Hex(ulong? n) => n.HasValue ? $"0x{n:X}" : "?";
    static DateTime? Utc(string? s) => DateTimeOffset.TryParse(s, Inv,
        DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var d) ? d.UtcDateTime : null;
    sealed record Ev(DateTime At, string Provider, int Id, long? Record, int Level, Dictionary<string, string> Data)
    {
        public string? Get(string k) => Data.GetValueOrDefault(k);
        public bool Is(string p, params int[] ids) => Eq(p, Provider) && (ids.Length == 0 || ids.Contains(Id));
        public string Ref => $"{Provider}/{Id} #{Record?.ToString() ?? "?"}";
    }
    sealed record Finding(string Level, string Area, string Detail, string Action, [property: System.Text.Json.Serialization.JsonIgnore] Issue Code);
    sealed record Dump(string File, DateTime Written, string Format, ulong? Code, ulong[] Args, string[] Debug);
    sealed record Incident(DateTime Logged, DateTime? EstimatedShutdown, string Type, string Direction,
        string[] Facts, string[] Before, string[] Sources,
        [property: System.Text.Json.Serialization.JsonIgnore] Situation EventKind,
        [property: System.Text.Json.Serialization.JsonIgnore] bool SleepTransition)
    {
        [System.Text.Json.Serialization.JsonIgnore] public int PriorCount { get; init; }
        [System.Text.Json.Serialization.JsonIgnore] public int SourceCount { get; init; }
        [System.Text.Json.Serialization.JsonIgnore] public string[] PriorSample { get; init; } = Array.Empty<string>();
        [System.Text.Json.Serialization.JsonIgnore] public string[] SourceSample { get; init; } = Array.Empty<string>();
    }
    sealed class Report
    {
        [System.Text.Json.Serialization.JsonIgnore]
        public Observations Seen { get; } = new();
        [System.Text.Json.Serialization.JsonIgnore]
        public ShareData Share { get; } = new();
        public DateTime Until { get; init; } = DateTime.UtcNow;
        public int Days { get; init; } = 30;
        public DateTime Since => Until.AddDays(-Days);
        public List<string> Coverage { get; } = new();
        public List<string> Gaps { get; } = new();
        public List<string> Hardware { get; } = new();
        public List<Finding> Findings { get; } = new();
        public List<Dump> Dumps { get; } = new();
        public List<Incident> Incidents { get; } = new();
        public List<string> History { get; } = new();
        public List<string> Timeline { get; } = new();
        public Dictionary<string, int> Counts { get; } = new();
        [System.Text.Json.Serialization.JsonIgnore]
        public Dictionary<string, string> Devices { get; } = new(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string, int> ataIds = new(StringComparer.OrdinalIgnoreCase);
        public string AtaName(string instance) => "ATA 实例 " + AtaIndex(instance);
        public int AtaIndex(string instance)
        {
            if (!ataIds.TryGetValue(instance, out int id)) { id = ataIds.Count + 1; ataIds[instance] = id; }
            return id;
        }
        public string Summary => Findings.Any(f => f.Level == "优先") ? "有优先处理项，请先查看证据与建议" :
            Incidents.Count > 0 || Findings.Count > 0 ? "发现需复核的记录" :
            Gaps.Count > 0 ? "采集不完整，无法全面判断" : "已读取的项目中未发现目标故障信号";
        public void Gap(string msg) => Gaps.Add(Clean(msg));
        public void Add(Issue code, string level, string area, string detail, string action)
        {
            var f = new Finding(level, area, detail, action, code);
            if (!Findings.Contains(f)) Findings.Add(f);
        }
    }

    static Ev Parse(string xml)
    {
        var root = XElement.Parse(xml);
        XNamespace ns = root.Name.Namespace;
        var sys = root.Element(ns + "System") ?? throw new InvalidDataException("缺 System");
        string p = (string?)sys.Element(ns + "Provider")?.Attribute("Name") ?? throw new InvalidDataException("缺来源");
        var t = Utc((string?)sys.Element(ns + "TimeCreated")?.Attribute("SystemTime")) ?? throw new InvalidDataException("无效时间");
        var data = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        int i = 0;
        foreach (var node in root.Elements().Where(n => n.Name.LocalName is "EventData" or "UserData")
            .Descendants().Where(n => !n.HasElements))
        {
            var key = (string?)node.Attribute("Name") ?? (node.Name.LocalName == "Data" ? "#" + i : node.Name.LocalName);
            if (node.Name.LocalName == "Data") i++;
            if (key.Equals("RawData", StringComparison.OrdinalIgnoreCase))
            {
                if (Eq(p, WH)) data["CPER"] = Cper(node.Value.Trim());
                continue;
            }
            if (!data.TryAdd(key, node.Value.Trim()) && data[key] != node.Value.Trim()) data[key] = "";
        }
        return new Ev(t, p, (int)sys.Element(ns + "EventID")!, (long?)sys.Element(ns + "EventRecordID"),
            (int?)sys.Element(ns + "Level") ?? 0, data);
    }

    // 6008 的二进制字段通常包含本地和 UTC 两份 SYSTEMTIME。
    // 仅当二者可相互校验且时间合理时才作为估计值，拒绝猜测本地化日期格式。
    static DateTime? Shutdown(Ev e)
    {
        if (e.Is(KP, 86)) return Utc(e.Get("ShutdownTime"));
        if (!e.Is(EL, 6008) || e.Get("Binary") is not { Length: >= 64 } s) return null;
        try
        {
            var b = Convert.FromHexString(s[..64]);
            int V(int n) => BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(n, 2));
            DateTime Read(int i, DateTimeKind kind) => new(V(i), V(i + 2), V(i + 6), V(i + 8), V(i + 10), V(i + 12), V(i + 14), kind);
            var utc = Read(16, DateTimeKind.Utc);
            return Read(0, DateTimeKind.Unspecified) == utc.ToLocalTime() && utc <= e.At ? utc : null;
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException) { return null; }
    }

    [SupportedOSPlatform("windows")]
    static List<Ev> Logs(Report r)
    {
        var events = new List<Ev>();
        string from = r.Since.AddMinutes(-30).ToString("yyyy-MM-ddTHH:mm:ss.fffZ", Inv);
        string to = r.Until.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", Inv);
        void Scan(string channel, string label, string condition, int cap)
        {
            int seen = 0, failed = 0, used = 0;
            string? first = null;
            try
            {
                var query = new EventLogQuery(channel, PathType.LogName,
                    $"*[System[TimeCreated[@SystemTime >= '{from}' and @SystemTime <= '{to}'] and ({condition})]]")
                { ReverseDirection = true };
                using var reader = new EventLogReader(query);
                while (true)
                {
                    using var row = reader.ReadEvent();
                    if (row == null) break;
                    if (++seen > cap) { r.Gap($"{label} 超过 {cap} 条，仅采用最近部分"); break; }
                    try
                    {
                        var e = Parse(row.ToXml());
                        if (Kind(e) != "") { events.Add(e); used++; }
                    }
                    catch (Exception ex) { failed++; first ??= ex.Message; }
                }
                r.Coverage.Add($"{label} 匹配 {used} 条（含前置 30 分钟）");
            }
            catch (Exception ex) { r.Gap($"{label} 读取中断，已取 {used} 条，{ex.Message}"); }
            if (failed > 0) r.Gap($"{label} 有 {failed} 条解析失败，{first}");
        }
        try
        {
            using var reader = new EventLogReader(new EventLogQuery("System", PathType.LogName, "*"));
            using var oldest = reader.ReadEvent();
            if (oldest?.TimeCreated is DateTime start)
            {
                r.Share.Oldest = start;
                r.Coverage.Add("System 最早可读记录 " + Time(start));
                if (start.ToUniversalTime() > r.Since) r.Gap("System 可读历史短于扫描范围，可能已轮转、清理或新装系统");
            }
            else r.Gap("System 无可读历史");
        }
        catch (Exception ex) { r.Gap("无法确认日志保留范围 " + ex.Message); }
        Scan("System", "开关机及蓝屏", "EventID=41 or EventID=86 or EventID=6008 or EventID=6006 or EventID=1074 or EventID=12 or EventID=13 or EventID=1001 or EventID=46 or EventID=161", 30000);
        Scan("System", "WHEA", $"Provider[@Name='{WH}']", 20000);
        Scan("System", "内存测试", $"Provider[@Name='{MEM}']", 2000);
        Scan("System", "磁盘与文件系统", "EventID=7 or EventID=51 or EventID=55 or EventID=129 or EventID=153 or EventID=157", 30000);
        Scan("System", "显示及处理器", "EventID=4101 or EventID=37", 10000);
        Scan("Application", "应用崩溃", "Provider[@Name='Application Error'] and EventID=1000", 5000);
        r.Seen.LogsLimited = r.Gaps.Count > 0;
        return events;
    }
    static readonly string[] Controllers = { "storahci", "stornvme", "storport", "iaStorA", "iaStorAC", "iaStorAVC", "iaStorVD", "iaStorV", "Microsoft-Windows-StorPort", "UASPStor", "storvsc", "vhdmp" };
    static string Kind(Ev e)
    {
        if (e.Is(KP, 41)) return "异常重启";
        if (e.Is(KP, 86)) return "热保护记录";
        if (e.Is(EL, 6008)) return "异常关机";
        if (e.Is(KG, 12)) return "启动";
        if (e.Is(KG, 13) || e.Is(EL, 6006) || e.Is("User32", 1074)) return "关机流程";
        if (e.Is(WER, 1001) || e.Is("BugCheck", 1001)) return "系统错误报告";
        if (e.Is("volmgr", 46, 161)) return "转储异常";
        if (e.Is(WH)) return "WHEA";
        if (e.Is(MEM)) return "内存测试";
        if (e.Is("disk", 7, 51, 153, 157) || (e.Id == 129 && Controllers.Any(p => Eq(p, e.Provider)))) return "存储";
        if (e.Is("Ntfs", 55) || e.Is("Microsoft-Windows-Ntfs", 55)) return "文件系统";
        if (e.Is("Display", 4101)) return "显示超时";
        if (e.Is("Microsoft-Windows-Kernel-Processor-Power", 37)) return "处理器限速";
        if (e.Is("Application Error", 1000)) return "应用崩溃";
        return "";
    }
    static (ulong? Code, ulong?[] Params) Stop(Ev e)
    {
        var args = new ulong?[4];
        ulong? code = null;
        if (e.Is(KP, 41))
        {
            code = Num(e.Get("BugcheckCode"));
            for (int i = 0; i < 4; i++) args[i] = Num(e.Get($"BugcheckParameter{i + 1}"));
        }
        else if (Kind(e) == "系统错误报告")
        {
            var s = e.Get("param1") ?? e.Get("#0") ?? e.Get("BugcheckCode") ?? "";
            var m = Regex.Match(s, @"^\s*(0x[\da-fA-F]{1,8})(?:\s*\(([^)]*)\))?\s*$", RegexOptions.IgnoreCase);
            if (m.Success)
            {
                code = Num(m.Groups[1].Value);
                var a = m.Groups[2].Value.Split(',');
                for (int i = 0; i < Math.Min(4, a.Length); i++) args[i] = Num(a[i]);
            }
        }
        return (code is > 0 and <= uint.MaxValue ? code : null, args);
    }
    static string PathFor(ulong code, ulong? first) => code switch
    {
        0x124 => first switch { 4 => "WHEA 不可纠正 PCIe 错误，核对设备及上游端口", 0 => "WHEA 机器检查，需核对错误记录及 MCA Bank", 0x10 => "WHEA 设备驱动错误源", _ => "WHEA 错误来源待核对" },
        0x101 => "处理器时钟中断超时，检查固件及稳定性",
        0x1A or 0x2E or 0x4E or 0x50 or 0x109 => "内存管理或访问异常，排查驱动及内存子系统",
        0x7A => "内核数据调页失败，核对参数 2、存储与内存",
        0x7B => "启动设备不可访问，检查控制器模式及驱动",
        0xEF or 0xF4 => "关键进程或线程终止，核对进程及调用栈",
        0x116 or 0x117 or 0x119 or 0x113 => "图形子系统，先检查显卡驱动与超时记录",
        0x9F => "驱动电源状态转换失败，检查睡眠与唤醒",
        0xD1 or 0xA or 0x7E or 0x3B => "内核或驱动异常，检查调用栈",
        _ => "待分析转储，无法指定部件"
    };

    static string Memory(Ev e)
    {
        var result = e.Get("CompletionType") ?? e.Get("Result");
        var bad = Num(e.Get("NumBadPages") ?? e.Get("BadPages"));
        if (Eq(result, "Pass") && bad > 0) return "字段冲突";
        if (Eq(result, "Fail") || bad > 0) return "检测失败";
        if (Eq(result, "Pass")) return "该次通过";
        return "结果未识别";
    }
    // UEFI CPER 头及 72 字节节描述符。只解析已知结构，不推断厂商特有数据。
    static string Cper(string raw)
    {
        const string invalid = "记录结构未识别";
        if (raw.Length is < 400 or > 2097152) return invalid;
        byte[] b;
        try { b = Convert.FromHexString(raw); } catch (FormatException) { return invalid; }
        uint U(int n) => BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(n, 4));
        int count = BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(10));
        uint len = U(20);
        if (U(0) != 0x52455043 || U(6) != uint.MaxValue || count is 0 or > 128 || len > b.Length || 128 + count * 72 > len || U(12) > 3) return invalid;
        var areas = new List<string>();
        for (int n = 0; n < count; n++)
        {
            int i = 128 + n * 72;
            uint pos = U(i), size = U(i + 4);
            if (pos < 128 + count * 72 || pos > len || size == 0 || size > len - pos) return invalid;
            string type = new Guid(b.AsSpan(i + 16, 16)).ToString("D");
            areas.Add(type switch
            {
                "9876ccad-47b4-4bdb-b65e-16f193c4f3db" => "通用处理器",
                "dc3ea0b0-a144-4797-b95b-53fa242b6e1d" => "x86/x64 处理器",
                "a5bc1114-6f64-4ede-b863-3e83ed7c83b1" => "平台内存",
                "d995e954-bbc1-430f-ad91-b44dcb3c6f35" => "PCIe",
                _ => "其他节"
            });
        }
        return new[] { "未纠正可恢复", "致命", "已纠正", "信息" }[U(12)] + " · " + string.Join("/", areas.Distinct());
    }
    static bool Corrected(Ev e) => e.Get("CPER") is string c && c != "记录结构未识别" ? c.StartsWith("已纠正") : e.Id is 17 or 19;
    static bool Severe(Ev e) => e.Get("CPER") is string c && c != "记录结构未识别" ?
        c.StartsWith("致命") || c.StartsWith("未纠正") : e.Level is 1 or 2 && !Corrected(e);
    static string Whea(Ev e, Report r)
    {
        string severity = e.Get("CPER") ?? e.Id switch { 17 or 19 => "已纠正", 18 when e.Level is 1 or 2 => "严重", _ => "级别待核实" };
        var name = e.Get("PrimaryDeviceName") ?? e.Get("DeviceInstanceId");
        var match = name != null && r.Devices.TryGetValue(name, out var friendly) ? friendly : null;
        string[] fields = { "ErrorSource", "ErrorType", "ApicId", "MCABank", "MciStat", "Bus", "Device", "Function", "VendorID", "DeviceID", "PrimaryDeviceName", "SecondaryDeviceName" };
        return severity + " " + string.Join(" ", fields.Where(k => !string.IsNullOrWhiteSpace(e.Get(k))).Select(k => k + "=" + Clean(e.Get(k)))) +
            (match == null ? "" : " 报告设备=" + match);
    }
    static string Show(Ev e, Report r)
    {
        string info = Kind(e) switch
        {
            "WHEA" => Whea(e, r),
            "内存测试" => Memory(e),
            "异常重启" => $"Bugcheck={Hex(Num(e.Get("BugcheckCode")))} PowerButtonTimestamp={Clean(e.Get("PowerButtonTimestamp"))}",
            "系统错误报告" => Hex(Stop(e).Code),
            "热保护记录" => Clean(e.Get("ThermalZoneDeviceInstance")) + " " + Clean(e.Get("ShutdownTime")),
            "显示超时" or "文件系统" or "存储" or "应用崩溃" => Clean(e.Get("DeviceName") ?? e.Get("DiskNumber") ?? e.Get("AppName") ?? e.Get("#0")),
            _ => ""
        };
        return $"{Time(e.At)} {Kind(e)} {e.Ref} {info}".Trim();
    }
    static bool Marker(Ev e) => e.Is(KP, 41, 86) || e.Is(EL, 6008) || Kind(e) == "系统错误报告" && Stop(e).Code.HasValue;
    // 同一个启动边界内关联 41、6008、1001、86。第二条 41 始终另起一组。
    static List<List<Ev>> Groups(List<Ev> events)
    {
        var result = new List<List<Ev>>();
        List<Ev>? current = null;
        DateTime? boot = null;
        foreach (var e in events)
        {
            if (e.Is(KG, 12)) { boot = e.At; current = null; continue; }
            if (!Marker(e)) continue;
            if (current == null || e.At - current[0].At > TimeSpan.FromMinutes(10)
                || (e.Is(KP, 41) && current.Any(x => x.Is(KP, 41)))
                || (e.Is(EL, 6008) && current.Any(x => x.Is(EL, 6008)))
                || ((boot == null || current[0].At - boot.Value > TimeSpan.FromMinutes(3)) && e.At - current[0].At > TimeSpan.FromMinutes(2)))
            {
                current = new List<Ev>(); result.Add(current);
            }
            current.Add(e);
        }
        return result;
    }
    static bool VerifiedThermal(Ev e) => e.Is(KP, 86) && Shutdown(e) is DateTime d && d <= e.At.AddSeconds(5)
        && !string.IsNullOrWhiteSpace(e.Get("ThermalZoneDeviceInstance"));
    static Incident Diagnose(List<Ev> group, List<Ev> all, Report r, DateTime floor)
    {
        var facts = new List<string>();
        var k = group.FirstOrDefault(e => e.Is(KP, 41));
        var stops = group.Select(Stop).Where(x => x.Code.HasValue).ToArray();
        var codes = stops.Select(x => x.Code!.Value).Distinct().ToArray();
        var p1 = stops.Where(x => x.Params[0].HasValue).Select(x => x.Params[0]!.Value).Distinct().ToArray();
        bool conflict = codes.Length > 1 || Enumerable.Range(0, 4).Any(i =>
            stops.Select(x => x.Params[i]).Where(a => a.HasValue).Distinct().Skip(1).Any());
        foreach (var s in stops.Select(x => $"{Hex(x.Code)} ({string.Join(", ", x.Params.Select(Hex))})").Distinct()) facts.Add("停止码 " + s);
        var button = Num(k?.Get("PowerButtonTimestamp"));
        bool pressed = button > 0 || Eq(k?.Get("LongPowerButtonPressDetected"), "true");
        if (pressed) facts.Add("有长按电源键线索，可能是在死机后操作");
        if (k != null && button == null) facts.Add("电源键时间戳缺失或无效");
        if (k != null && Num(k.Get("BugcheckCode")) is null or > uint.MaxValue) facts.Add("停止码字段缺失或无效");
        bool sleep = Num(k?.Get("SleepInProgress")) > 0 || Eq(k?.Get("ConnectedStandbyInProgress"), "true");
        if (sleep) facts.Add("检查睡眠或待机状态转换");
        bool heat = group.Any(VerifiedThermal);
        if (heat) facts.Add("记录了热保护关机，核对热区与散热");
        var times = group.Where(e => e.Is(EL, 6008) || VerifiedThermal(e)).Select(Shutdown)
            .Where(x => x != null && x >= floor && x <= group[0].At.AddSeconds(5)).Select(x => x!.Value).ToArray();
        DateTime? estimate = times.Length > 0 ? times.Max() : null;
        if (times.Length > 1 && times.Max() - times.Min() > TimeSpan.FromMinutes(2))
        { estimate = null; facts.Add("关机时刻冲突，未关联故障前事件"); }
        string type, area;
        Situation situation;
        if (conflict || heat && codes.Length > 0) { situation = Situation.Conflict; type = "记录冲突"; area = "核对原始事件及转储，暂不合并归因"; }
        else if (codes.Length > 0)
        {
            situation = Situation.Crash; type = "蓝屏或系统停止"; area = PathFor(codes[0], p1.Length == 1 ? p1[0] : null);
            var targets = group.Where(x => Kind(x) == "系统错误报告").Select(x => x.Get("param2") ?? x.Get("#1"))
                .Where(s => !string.IsNullOrWhiteSpace(s)).ToArray();
            var linked = r.Dumps.Where(d => targets.Any(t => Eq(t, d.File))).ToArray();
            if (linked.Length > 1) facts.Add("多个候选转储，未合并参数");
            else if (linked.Length == 1)
            {
                var d = linked[0];
                var lowerBound = estimate?.AddMinutes(-5) ?? group[0].At.AddMinutes(-10);
                if (d.Written > group[^1].At.AddMinutes(5) || d.Written < floor || d.Written < lowerBound)
                    facts.Add("同名转储时间不符，未配对");
                else if (!d.Code.HasValue || d.Args.Length != 4) facts.Add("同名文件没有完整转储头");
                else if (d.Code != codes[0] || stops.Any(s => Enumerable.Range(0, 4).Any(i => s.Params[i].HasValue && s.Params[i] != d.Args[i])))
                {
                    facts.Add("同名转储与日志不一致，可能被覆盖，未配对");
                    area = "日志与转储存在分歧，核对文件及时间";
                }
                else
                {
                    facts.Add("按路径、时间及停止码匹配转储 " + Path.GetFileName(d.File) + "，参数 1 " + Hex(d.Args[0]));
                    area = PathFor(codes[0], d.Args[0]);
                }
            }
        }
        else if (heat) { situation = Situation.Heat; type = "热保护关机"; area = "检查散热、风扇和固件，避免高负载复现"; }
        else if (pressed) { situation = Situation.Button; type = "有长按电源键记录"; area = "询问操作前是否死机或黑屏"; }
        else if (k != null || group.Any(e => e.Is(EL, 6008))) { situation = Situation.Shutdown; type = "异常关机，原因未明"; area = "核对转储设置、卡死与供电情况"; }
        else { situation = Situation.Uncertain; type = "热事件信息不足"; area = "核对热区与关机时间"; }
        int priorCount = 0;
        string[] priorSample = Array.Empty<string>();
        var before = new List<string>();
        if (estimate is DateTime t)
        {
            var begin = t.AddMinutes(-30) > floor ? t.AddMinutes(-30) : floor;
            int lo = 0, hi = all.Count;
            while (lo < hi) { int mid = lo + (hi - lo) / 2; if (all[mid].At < begin) lo = mid + 1; else hi = mid; }
            var prior = all.Skip(lo).TakeWhile(e => e.At < t).Where(e =>
                Kind(e) is "存储" or "文件系统" or "WHEA" or "显示超时" or "处理器限速" or "应用崩溃" or "转储异常" or "关机流程").ToList();
            priorCount = prior.Count;
            priorSample = prior.TakeLast(5).Select(EventLine).ToArray();
            foreach (var e in prior.TakeLast(30))
                before.Add((t - e.At <= TimeSpan.FromSeconds(30) ? "30秒内 " : t - e.At <= TimeSpan.FromMinutes(5) ? "5分钟内 " : "30分钟内 ") + Show(e, r));
            if (prior.Count > 30) facts.Add($"前置事件 {prior.Count} 条，仅显示最后 30 条");
            if (t < r.Since) facts.Add("估计关机早于扫描起点，前置记录可能不全");
            var near = prior.Where(e => e.At >= t.AddMinutes(-5) && Kind(e) is "存储" or "文件系统" or "显示超时" or "WHEA").GroupBy(Kind);
            var signals = prior.Where(e => e.At >= t.AddMinutes(-5) && Kind(e) == "存储").Select(e => e.Id).Distinct().ToArray();
            if (signals.Length >= 2 && type == "异常关机，原因未明")
                area = "前 5 分钟有多类存储异常，优先核对设备与控制器，因果未定";
            foreach (var g in near) facts.Add($"关机前 5 分钟有 {g.Count()} 条{g.Key}记录，时间相关，未证明因果");
        }
        else facts.Add("无可靠关机时刻，不以启动日志时间倒推 30 秒");
        return new(group[0].At, estimate, type, area, facts.ToArray(), before.ToArray(), group.Select(e => Show(e, r)).ToArray(), situation, sleep)
        {
            PriorCount = priorCount,
            PriorSample = priorSample,
            SourceCount = group.Count,
            SourceSample = group.Take(8).Select(EventLine).ToArray()
        };
    }

    static void Analyze(IEnumerable<Ev> input, Report r)
    {
        var all = input.Where(e => e.At >= r.Since.AddMinutes(-30) && e.At <= r.Until && Kind(e) != "")
            .DistinctBy(e => (e.Provider, e.Id, e.At, e.Record)).OrderBy(e => e.At).ThenBy(e => e.Record).ToList();
        var recent = all.Where(e => e.At >= r.Since).ToList();
        r.Seen.CountEvents(recent);
        r.Share.Collect(recent);
        foreach (var g in recent.GroupBy(Kind)) r.Counts[g.Key] = g.Count();
        var boots = all.Where(e => e.Is(KG, 12)).Select(e => e.At).ToArray();
        DateTime last = r.Since.AddMinutes(-30);
        foreach (var g in Groups(all))
        {
            int idx = Array.BinarySearch(boots, g[0].At);
            if (idx < 0) idx = ~idx - 1;
            if (idx >= 1 && boots[idx - 1] > last) last = boots[idx - 1];
            if (g[0].At >= r.Since) r.Incidents.Add(Diagnose(g, all, r, last));
            last = g[^1].At;
        }
        r.Incidents.Reverse();
        foreach (var g in r.Incidents.GroupBy(x => x.Direction).Where(x => x.Count() >= 2))
            r.History.Add($"重复排查方向 {g.Count()} 组 · {g.Key}");
        foreach (int days in new[] { 1, 7, 30, 90 }.Where(d => d <= r.Days))
            r.History.Add($"近 {days} 天按记录时间归组 {r.Incidents.Count(x => x.Logged >= r.Until.AddDays(-days))} 组");
        if (recent.Any(e => Kind(e) == "系统错误报告" && !Stop(e).Code.HasValue)) r.Gap("部分 1001 无法提取停止码，未作为蓝屏依据");
        if (recent.Any(e => e.Is(KP, 41) && Num(e.Get("BugcheckCode")) is null or > uint.MaxValue)) r.Gap("部分 41 缺少有效停止码");
        if (recent.Any(e => e.Is(KP, 86) && !VerifiedThermal(e))) r.Gap("部分热事件缺少有效热区或时间");
        if (recent.Any(VerifiedThermal)) r.Add(Issue.Heat, "优先", "散热", "系统记录了热保护关机", "检查热区、风扇与固件，避免高负载测试");
        var tests = recent.Where(e => e.Is(MEM)).ToList();
        r.Coverage.Add(tests.Count == 0 ? "内存测试未见结果，未主动运行内存测试" : "最近内存测试 " + Time(tests[^1].At) + " " + Memory(tests[^1]));
        if (tests.Any(e => Memory(e) == "检测失败"))
        {
            var fail = tests.Last(e => Memory(e) == "检测失败");
            bool later = tests.Any(e => e.At > fail.At && Memory(e) == "该次通过");
            r.Add(Issue.Memory, later ? "复核" : "优先", "内存子系统", Time(fail.At) + " 测试失败" + (later ? "，后续有通过记录" : ""),
                "复测内存稳定性，核对频率、插槽及内存控制器，不能指定某根内存条");
        }
        if (tests.Any(e => Memory(e) is "结果未识别" or "字段冲突")) r.Gap("内存结果缺失或冲突，请核对原始记录");
        if (recent.Any(e => e.Is("disk", 7))) r.Add(Issue.BadBlock, "优先", "磁盘", "有坏块事件", "先备份，核对设备编号及厂商检测结果");
        if (recent.Any(e => Kind(e) is "存储" or "文件系统")) r.Add(Issue.Storage, "复核", "存储路径", "有 I/O、移除或文件系统记录", "先确认受影响的卷和设备，再查备份、控制器、驱动及连接");
        if (recent.Any(e => e.Is("Display", 4101))) r.Add(Issue.Graphics, "复核", "图形", "显示驱动超时恢复", "检查驱动版本、负载及 LiveKernelReports");
        if (recent.Any(e => Kind(e) == "处理器限速")) r.Add(Issue.Cpu, "复核", "处理器", "固件限制过处理器速度", "核对功耗策略及散热，不据此判定 CPU 损坏");
        if (recent.Any(e => Kind(e) == "转储异常")) r.Add(Issue.DumpFailure, "复核", "转储", "存在 volmgr 异常", "检查转储配置、页面文件和可用空间");
        var wh = recent.Where(e => e.Is(WH)).ToArray();
        if (wh.Length > 0)
        {
            if (wh.Any(e => e.Get("CPER") == "记录结构未识别")) r.Gap("部分 WHEA 原始记录无法验证，仅展示可读字段");
            bool severe = wh.Any(Severe);
            r.Add(Issue.Hardware, severe ? "优先" : "复核", "WHEA", $"{wh.Length} 条记录，含 {wh.Count(Corrected)} 条常见已纠正事件",
                "核对错误记录、重复 APIC/Bank 或 PCIe 路径，报告端口可能只是上游设备");
            foreach (var g in wh.GroupBy(e => Whea(e, r)).OrderByDescending(g => g.Count()).Take(10))
                r.History.Add($"WHEA ×{g.Count()} {g.Key}");
        }
        if (recent.Count > 300) r.Coverage.Add($"详细时间线显示最近 300 / {recent.Count} 条，统计使用全部匹配记录");
        r.Timeline.AddRange(recent.TakeLast(300).Reverse().Select(e => Show(e, r)));
        if (r.Dumps.Any(x => x.Code != null)) r.Add(Issue.Dump, "复核", "转储", "存在可读的内核错误码", "结合文件时间与事件核对，LiveKernelReports 可能未引发重启");
    }

    // 仅执行本机的固定查询。以 UTF-8 JSON 逐项接收，失败的查询各自记录。
    const string InventoryScript = """
    $ErrorActionPreference='Stop'
    $ProgressPreference='SilentlyContinue'
    $WarningPreference='SilentlyContinue'
    [Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false)
    function Emit($key,$obj) {
      [Console]::WriteLine((ConvertTo-Json -Compress -Depth 5 -InputObject @{K=$key;V=$obj}))
    }
    function Query($key,[scriptblock]$block) {
      try {
        $values=@(& $block)
        if($values.Count -eq 0){ Emit 'Empty' $key }
        foreach($row in $values){ Emit $key $row }
      } catch { Emit 'Error' ($key+' '+$_.Exception.Message) }
    }
    Query OS {Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber,@{n='Boot';e={$_.LastBootUpTime.ToString('o')}},@{n='UptimeHours';e={[math]::Round(((Get-Date)-$_.LastBootUpTime).TotalHours,1)}}}
    Query PC {Get-CimInstance Win32_ComputerSystem | Select-Object Manufacturer,Model,TotalPhysicalMemory}
    Query Board {Get-CimInstance Win32_BaseBoard | Select-Object Manufacturer,Product,Version}
    Query BIOS {Get-CimInstance Win32_BIOS | Select-Object SMBIOSBIOSVersion,@{n='Release';e={$_.ReleaseDate.ToString('yyyy-MM-dd')}}}
    Query CPU {Get-CimInstance Win32_Processor | Select-Object Name,NumberOfCores,NumberOfLogicalProcessors}
    Query RAM {Get-CimInstance Win32_PhysicalMemory | Select-Object BankLabel,DeviceLocator,Manufacturer,PartNumber,Capacity,ConfiguredClockSpeed,Speed}
    Query Slots {Get-CimInstance Win32_PhysicalMemoryArray | Select-Object MemoryDevices}
    Query GPU {Get-CimInstance Win32_VideoController | Select-Object Name,DriverVersion,ConfigManagerErrorCode}
    Query PCI {Get-CimInstance Win32_PnPEntity -Filter "PNPDeviceID LIKE 'PCI%'" | Select-Object Name,PNPDeviceID,ConfigManagerErrorCode}
    Query Driver {Get-CimInstance Win32_PnPSignedDriver | Where-Object {$_.DeviceClass -in @('DISPLAY','SCSIADAPTER','HDC','DISKDRIVE')} | Select-Object DeviceName,DriverVersion,DriverProviderName,InfName}
    Query Drive {Get-CimInstance Win32_DiskDrive | Select-Object Index,Model,Size,FirmwareRevision,Status}
    Query Disk {
      Get-PhysicalDisk | ForEach-Object {
        $d=$_
        $n=$null
        if([string]$d.BusType -in @('NVMe','17')){
          try {
            $mapped=@(Get-Disk -ErrorAction Stop | Where-Object {
              [string]$_.BusType -in @('NVMe','17') -and $_.Size -eq $d.Size -and
              ((![string]::IsNullOrWhiteSpace($d.UniqueId) -and $_.UniqueId -eq $d.UniqueId) -or
               (![string]::IsNullOrWhiteSpace($d.SerialNumber) -and $_.SerialNumber -eq $d.SerialNumber))
            })
            if($mapped.Count -eq 1){$n=$mapped[0].Number}
          } catch {Emit 'Error' ('NVMe mapping '+$_.Exception.Message)}
        }
        [pscustomobject]@{Id=$d.DeviceId;Number=$n;Name=$d.FriendlyName;Bus=[string]$d.BusType;Health=[string]$d.HealthStatus;Size=$d.Size;Firmware=$d.FirmwareVersion}
        try {
          $d | Get-StorageReliabilityCounter -ErrorAction Stop | Select-Object @{n='ForId';e={$d.DeviceId}},Temperature,PowerOnHours,Wear,ReadErrorsUncorrected,WriteErrorsUncorrected
        } catch {Emit 'Error' ('Counters '+$d.DeviceId+' '+$_.Exception.Message)}
      }
    }
    Query Battery {
      $data=@(Get-CimInstance -Namespace root/wmi -ClassName BatteryStaticData)
      $caps=@(Get-CimInstance -Namespace root/wmi -ClassName BatteryFullChargedCapacity)
      foreach($b in $data){
        $match=@($caps | Where-Object {$_.InstanceName -eq $b.InstanceName})
        $v=$null
        if($match.Count -eq 1){$v=$match[0].FullChargedCapacity}
        [pscustomobject]@{Design=$b.DesignedCapacity;Full=$v}
      }
    }
    Query ATA {
      Get-CimInstance -Namespace root/wmi -ClassName MSStorageDriver_FailurePredictData | ForEach-Object {
        [pscustomobject]@{Name=$_.InstanceName;Raw=[Convert]::ToBase64String($_.VendorSpecific)}
      }
    }
    Query Predict {Get-CimInstance -Namespace root/wmi -ClassName MSStorageDriver_FailurePredictStatus | Select-Object InstanceName,PredictFailure}
    """;
    static (int Exit, string Output, string Error) Run(string exe, string[] args, int seconds, bool ps)
    {
        var si = new ProcessStartInfo(exe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
            WorkingDirectory = Path.GetDirectoryName(exe)!
        };
        foreach (string arg in args) si.ArgumentList.Add(arg);
        if (ps) si.Environment["PSModulePath"] = Path.Combine(si.WorkingDirectory, "Modules");
        else foreach (string key in new[] { "_NT_SYMBOL_PATH", "_NT_ALT_SYMBOL_PATH", "_NT_DEBUGGER_EXTENSION_PATH", "_NT_EXECUTABLE_IMAGE_PATH", "_NT_SOURCE_PATH" }) si.Environment.Remove(key);
        using var proc = Process.Start(si) ?? throw new IOException("子进程未启动");
        var output = proc.StandardOutput.ReadToEndAsync();
        var err = proc.StandardError.ReadToEndAsync();
        if (!proc.WaitForExit(seconds * 1000))
        {
            try { proc.Kill(true); } catch (InvalidOperationException) { }
            throw new TimeoutException($"超过 {seconds} 秒，已请求停止");
        }
        if (!Task.WaitAll(new Task[] { output, err }, 5000)) throw new TimeoutException("输出读取超时");
        return (proc.ExitCode, output.Result, err.Result);
    }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint creation, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle handle, uint code, byte[] input, int inputLength,
        [Out] byte[] output, int outputLength, out int returned, IntPtr overlapped);
    // IOCTL_STORAGE_QUERY_PROPERTY 只读请求 NVMe SMART / Health log 02h。
    static byte[] ReadNvme(int number)
    {
        using var h = CreateFileW(@"\\.\PhysicalDrive" + number, 0, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (h.IsInvalid) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        var q = new byte[560];
        void W(int i, int value) => BinaryPrimitives.WriteInt32LittleEndian(q.AsSpan(i, 4), value);
        W(0, 49); W(8, 3); W(12, 2); W(16, 2); W(24, 40); W(28, 512);
        var b = new byte[q.Length];
        if (!DeviceIoControl(h, 0x002D1400, q, q.Length, b, b.Length, out int got, IntPtr.Zero))
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        return NvmePage(b, got);
    }
    static byte[] NvmePage(byte[] b, int got)
    {
        int I(int i) => BinaryPrimitives.ReadInt32LittleEndian(b.AsSpan(i, 4));
        if (got > b.Length || got < 560 || I(0) != 48 || I(4) != 48 || I(8) != 3 || I(12) != 2 ||
           I(24) < 40 || I(24) > got - 520 || I(28) < 512 || I(28) > got - 8 - I(24))
            throw new InvalidDataException("NVMe 响应长度或协议不符");
        return b.AsSpan(8 + I(24), 512).ToArray();
    }
    static void Nvme(byte[] b, string name, Report r, string diskId = "?")
    {
        if (b.Length != 512 || b.All(v => v == 0) || b.All(v => v == 255) || b[3] > 100 || b[4] > 100) throw new InvalidDataException("无效健康页");
        BigInteger N(int i) => new BigInteger(b.AsSpan(i, 16), true, false);
        int k = b[1] + 256 * b[2];
        string temp = k is > 0 and < 65535 ? (k - 273) + " °C" : "未知";
        r.Hardware.Add($"{name} · NVMe 控制器 SMART · 警告 0x{b[0]:X2}，温度 {temp}，备用 {b[3]}%，阈值 {b[4]}%，寿命消耗 {b[5]}%，通电 {N(128)} h，异常断电 {N(144)}，介质错误 {N(160)}，错误日志条目 {N(176)}");
        r.Share.Machine.Add($"NVMe SMART | DiskId={diskId} CriticalWarning=0x{b[0]:X2} TemperatureC={(k is > 0 and < 65535 ? (k - 273).ToString(Inv) : "?")} AvailableSpare={b[3]}% SpareThreshold={b[4]}% PercentageUsed={b[5]}% PowerOnHours={N(128)} UnsafeShutdowns={N(144)} MediaErrors={N(160)} ErrorLogEntries={N(176)}");
        r.Seen.SsdRead++;
        if (b[0] == 0 && N(160) == 0 && b[3] >= b[4] && b[5] < 100) r.Seen.SsdClear++;
        if (b[0] != 0 || N(160) > 0 || b[3] < b[4])
            r.Add(Issue.Drive, "优先", name, $"NVMe 警告 0x{b[0]:X2}，累计介质错误 {N(160)}，备用 {b[3]}% / 阈值 {b[4]}%",
                "先备份，核对厂商诊断与后续计数增量。累计值不代表本次重启原因");
        if (b[5] >= 100) r.Add(Issue.Wear, "复核", name, "NVMe 估算寿命消耗达到 100% 或以上", "核对厂商耐久度并安排备份");
    }
    static string Ata(byte[] raw)
    {
        if (raw.Length < 362) throw new InvalidDataException("ATA 数据过短");
        var list = new List<string>();
        for (int i = 2; i < 362; i += 12)
        {
            int id = raw[i];
            if (id is not (5 or 9 or 194 or 197 or 198 or 199)) continue;
            ulong n = 0;
            for (int j = 5; j >= 0; j--) n = (n << 8) | raw[i + 5 + j];
            list.Add($"{id}={n}");
        }
        return list.Count == 0 ? throw new InvalidDataException("无可识别的 ATA 属性") : string.Join(" ", list);
    }

    static void Inventory(Report r)
    {
        string exe = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
        var result = Run(exe, new[]{"-NoProfile","-NonInteractive","-EncodedCommand",
            Convert.ToBase64String(Encoding.Unicode.GetBytes(InventoryScript))}, 100, true);
        if (result.Exit != 0 || !string.IsNullOrWhiteSpace(result.Error)) r.Gap("系统硬件采集 " + result.Exit + " " + result.Error);
        if (string.IsNullOrWhiteSpace(result.Output)) r.Gap("无硬件采集输出");
        foreach (var line in result.Output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            try { InventoryRow(line, r); }
            catch (Exception ex) { r.Gap("硬件记录 " + ex.Message); }
        }
    }
    static void InventoryRow(string line, Report r)
    {
        using var doc = JsonDocument.Parse(line);
        var key = doc.RootElement.GetProperty("K").GetString();
        var v = doc.RootElement.GetProperty("V");
        string S(string n) => v.TryGetProperty(n, out var a) ? Clean(a.ToString()) : "未知";
        ulong? N(string n) => Num(S(n));
        string Props() => string.Join("，", v.EnumerateObject().Select(p => p.Name + "=" + Clean(p.Value.ToString())));
        r.Share.Inventory(key, v);
        switch (key)
        {
            case "Empty":
                if (v.ToString() is "Battery" or "ATA" or "Predict") r.Coverage.Add(v + " 未发现设备或接口不支持");
                else r.Gap(v + " 无可用数据");
                return;
            case "Error": r.Gap(v.ToString()); return;
            case "PCI":
                if (S("PNPDeviceID") != "未知") r.Devices[S("PNPDeviceID")] = S("Name");
                if (N("ConfigManagerErrorCode") > 0) r.Add(Issue.Device, "复核", "PCI " + S("Name"), "设备状态码 " + S("ConfigManagerErrorCode"), "核对设备管理器，可能是主动禁用");
                return;
            case "Battery":
                if (N("Design") is ulong design && design > 0 && design < uint.MaxValue && N("Full") is ulong full && full > 0 && full < uint.MaxValue)
                {
                    double percent = 100d * full / design;
                    r.Hardware.Add($"电池 · 满充 {full} / 设计 {design}，容量比 {percent:F1}%");
                    if (percent < 80) r.Add(Issue.Battery, "复核", "电池", $"容量比 {percent:F1}%", "80% 为提示阈值，不能据此判断掉电原因");
                }
                else r.Gap("电池容量数据不足");
                return;
            case "Disk" when v.TryGetProperty("ForId", out _):
                r.Hardware.Add("磁盘计数 · " + Props());
                if (N("ReadErrorsUncorrected") > 0 || N("WriteErrorsUncorrected") > 0)
                    r.Add(Issue.Drive, "优先", "物理盘 ID " + S("ForId"), "存在累计不可纠正读写错误", "检查备份，核对厂商诊断及计数变化");
                if (N("Temperature") == null && N("Wear") == null && N("ReadErrorsUncorrected") == null && N("WriteErrorsUncorrected") == null) r.Gap("物理盘 " + S("ForId") + " 可靠性计数缺失");
                return;
            case "Disk":
                string name = "物理盘 " + S("Id") + " " + S("Name");
                r.Hardware.Add("磁盘 · " + Props());
                if (Eq(S("Health"), "Unhealthy") || S("Health") == "2") r.Add(Issue.Drive, "优先", name, "Windows 报告 Unhealthy", "优先备份，使用厂商诊断");
                else if (Eq(S("Health"), "Warning") || S("Health") == "1") r.Add(Issue.Drive, "复核", name, "Windows 报告 Warning", "检查存储状态");
                else if (!Eq(S("Health"), "Healthy") && S("Health") != "0") r.Gap(name + " 健康状态未确定");
                if (Eq(S("Bus"), "NVMe") || S("Bus") == "17")
                {
                    try
                    {
                        if (N("Number") is not ulong num || num > int.MaxValue) throw new InvalidDataException("无法唯一映射磁盘号");
                        var read = Task.Run(() => ReadNvme((int)num));
                        Nvme(read.WaitAsync(TimeSpan.FromSeconds(12)).GetAwaiter().GetResult(), name, r, N("Id")?.ToString(Inv) ?? "?");
                    }
                    catch (Exception ex) { r.Share.Checks.Add("NVMe SMART unavailable | DiskId=" + (N("Id")?.ToString(Inv) ?? "?")); r.Gap(name + " NVMe SMART 未读取，" + ex.Message); }
                }
                return;
            case "ATA":
                string attrs = Ata(Convert.FromBase64String(v.GetProperty("Raw").GetString()!));
                r.Share.Machine.Add($"ATA #{r.AtaIndex(S("Name"))} | vendor raw: " + attrs);
                r.Hardware.Add(r.AtaName(S("Name")) + " · 厂商原始值 " + attrs + "（5 重映射、9 通电、194 温度、197 待处理、198 不可纠正、199 CRC，编码以厂商为准）");
                return;
            case "Predict":
                bool failing = Eq(S("PredictFailure"), "True");
                r.Share.Machine.Add($"ATA #{r.AtaIndex(S("InstanceName"))} | PredictFailure=" + (bool.TryParse(S("PredictFailure"), out bool prediction) ? prediction.ToString() : "?"));
                string device = r.AtaName(S("InstanceName"));
                r.Hardware.Add(device + " · 驱动故障预测 " + S("PredictFailure"));
                if (failing) r.Add(Issue.Drive, "优先", device, "存储驱动返回故障预测警告", "先备份，核对厂商诊断及设备");
                return;
            default: r.Hardware.Add(key + " · " + Props()); return;
        }
    }

    static Dump Header(string path, DateTime when, byte[] b)
    {
        string sig = b.Length >= 8 ? Encoding.ASCII.GetString(b, 0, 8) : "";
        bool wide = sig == "PAGEDU64";
        if (!wide && sig != "PAGEDUMP")
            return new(path, when, sig.StartsWith("MDMP", StringComparison.Ordinal) ? "MDMP，需调试器" : "未知或不完整", null, Array.Empty<ulong>(), Array.Empty<string>());
        if (b.Length < (wide ? 96 : 60)) throw new InvalidDataException("内核转储头截断");
        ulong code = BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(wide ? 0x38 : 0x28));
        var args = new ulong[4];
        for (int i = 0; i < 4; i++) args[i] = wide ? BinaryPrimitives.ReadUInt64LittleEndian(b.AsSpan(0x40 + i * 8)) :
            BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(0x2c + i * 4));
        return new(path, when, sig, code is 0 or 0x45474150 ? null : code, args, Array.Empty<string>());
    }
    static string[] DebugDump(string exe, string path)
    {
        var p = Run(exe, new[] { "-sins", "-z", path, "-c", ".bugcheck; !analyze -v; k 8; q" }, 90, false);
        if (p.Exit != 0) throw new IOException("CDB 退出码 " + p.Exit + " " + Clean(p.Error));
        var lines = p.Output.Split('\n').Select(x => x.Trim()).Where(x =>
            Regex.IsMatch(x, @"^(PROCESS_NAME:|MODULE_NAME:|IMAGE_NAME:|FAILURE_BUCKET_ID:|BUGCHECK_CODE:|BUGCHECK_P[1-4]:|Bugcheck code |Arguments |SYMBOL_NAME:|\*\*\* (ERROR|WARNING)|[0-9a-fA-F]{2}\s+[0-9a-fA-F]+\x60?[0-9a-fA-F]+\s+)"))
            .Select(Clean).Distinct().Take(28).ToArray();
        if (!lines.Any(s => s.StartsWith("IMAGE_NAME:") || s.StartsWith("FAILURE_BUCKET_ID:") || s.StartsWith("PROCESS_NAME:")))
            throw new InvalidDataException("CDB 未返回足够的分析数据，请核对符号与文件");
        return lines;
    }
    static void Dumps(Report r, string? cdb)
    {
        var root = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        r.Share.DebuggerRequested = cdb != null;
        var found = new List<FileInfo>();
        void Search(string dir, string pattern, bool recursive)
        {
            try
            {
                var opt = new EnumerationOptions { IgnoreInaccessible = false, RecurseSubdirectories = recursive, AttributesToSkip = FileAttributes.ReparsePoint, MaxRecursionDepth = 4 };
                var folder = new DirectoryInfo(Path.Combine(root, dir));
                if (folder.Attributes.HasFlag(FileAttributes.ReparsePoint)) { r.Gap(dir + " 跳过重解析点"); return; }
                var files = folder.EnumerateFiles(pattern, opt).Where(f => f.LastWriteTimeUtc >= r.Since && f.LastWriteTimeUtc <= r.Until).ToArray();
                r.Coverage.Add(Path.Combine(dir, pattern) + " 按修改时间找到 " + files.Length + " 个文件");
                r.Share.Checks.Add($"{(dir.Length == 0 ? pattern : dir)} files={files.Length}");
                found.AddRange(files);
            }
            catch (DirectoryNotFoundException) { r.Share.Checks.Add(dir + " not-found"); r.Coverage.Add(dir + " 目录不存在"); }
            catch (Exception ex)
            {
                if (ex is UnauthorizedAccessException) r.Seen.Restricted = true;
                r.Share.Checks.Add((dir.Length == 0 ? pattern : dir) + (ex is UnauthorizedAccessException ? " access-denied" : " unavailable"));
                r.Gap("转储目录 " + dir + " " + ex.Message);
            }
        }
        Search("Minidump", "*.dmp", false);
        Search("", "MEMORY.DMP", false);
        Search("LiveKernelReports", "*.dmp", true);
        if (found.Count > 100) r.Gap("仅读取最新 100 个转储头");
        if (cdb == null) r.Coverage.Add("基础模式仅读取转储头，未调用 CDB");
        else r.Coverage.Add("CDB 深度分析最多处理最新 3 个文件，符号缺失会影响调用栈");
        int n = 0;
        foreach (var f in found.OrderByDescending(x => x.LastWriteTimeUtc).Take(100))
        {
            try
            {
                byte[] b = new byte[96];
                using (var stream = f.Open(FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    int got = stream.ReadAtLeast(b, b.Length, false);
                    if (got < b.Length) Array.Resize(ref b, got);
                }
                var d = Header(f.FullName, f.LastWriteTimeUtc, b);
                if (cdb != null && ++n <= 3)
                {
                    try { d = d with { Debug = DebugDump(cdb, f.FullName) }; }
                    catch (Exception ex) { r.Gap("CDB " + f.Name + " " + ex.Message); }
                }
                if (d.Code == null && d.Debug.Length == 0) r.Gap(f.Name + " 未能解析停止码");
                r.Dumps.Add(d);
            }
            catch (Exception ex)
            {
                if (ex is UnauthorizedAccessException) r.Seen.Restricted = true;
                r.Gap(f.Name + " 转储读取失败 " + ex.Message);
            }
        }
    }

    static string Save(Report r, string? folder)
    {
        var desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        var docs = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
        var targets = folder == null ? new[] { desktop, docs, Path.GetTempPath() } : new[] { folder };
        var exports = Exports(r);
        foreach (var dir in targets.Where(x => !string.IsNullOrWhiteSpace(x)).Distinct())
        {
            string path = Path.Combine(dir, "HardwareDiag-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N")[..8]);
            var written = new List<string>();
            try
            {
                Directory.CreateDirectory(path);
                foreach (var pair in exports)
                {
                    string file = Path.Combine(path, pair.Name);
                    using var stream = new FileStream(file, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                    written.Add(file);
                    using var writer = new StreamWriter(stream, new UTF8Encoding(pair.Name.EndsWith(".txt")));
                    writer.Write(pair.Content);
                }
                return Path.GetFullPath(path);
            }
            catch (Exception ex)
            {
                foreach (var file in written) { try { File.Delete(file); } catch { } }
                Console.Error.WriteLine("报告写入失败 " + path + " " + ex.Message);
            }
        }
        throw new IOException("未能写入报告，请使用 --out 指定可写目录");
    }

    const string Help = """
    HardwareDiagnosticsTool 2.2
      双击运行，或在终端使用以下选项
      --days 1..90           默认 30 天
      --out "D:\Reports"     指定报告父目录，未指定时依次尝试桌面、文档、临时目录
      --cdb "绝对路径\cdb.exe"  可选，仅使用可信 Windows SDK 调试器分析本机最近 3 个转储
      --no-pause             完成后直接退出
      --self-test            仅运行内置模拟测试，不读取本机日志或硬件
      --help                 显示帮助
    中英文各生成一份网页和纯文本报告，底部附有可复制的诊断资料。详细记录保存在 report.json。
    结果只写入本地。报告含设备信息、文件路径等数据，对外分享前请脱敏。
    退出码 0 完成，1 执行失败，2 参数或平台错误，3 已出报告但有采集缺口。
    """;
    static int Main(string[] args)
    {
        Console.OutputEncoding = new UTF8Encoding(false);
        if (args.Length == 1 && args[0] == "--help") { Console.WriteLine(Help); return 0; }
        try
        {
            if (args.Length == 1 && args[0] == "--self-test") return Tests();
            int days = 30;
            string? folder = null, cdb = null;
            for (int i = 0; i < args.Length; i++)
            {
                string op = args[i];
                if (op == "--no-pause") continue;
                if (++i >= args.Length || args[i].StartsWith("--") || string.IsNullOrWhiteSpace(args[i])) throw new ArgumentException("缺少参数 " + op);
                string value = args[i];
                switch (op)
                {
                    case "--days": if (!int.TryParse(value, out days) || days is < 1 or > 90) throw new ArgumentException("天数须为 1 至 90"); break;
                    case "--out": folder = Path.GetFullPath(value); break;
                    case "--cdb":
                        if (!Path.IsPathFullyQualified(value) || value.StartsWith(@"\\") || !Eq(Path.GetFileName(value), "cdb.exe") || !File.Exists(value))
                            throw new ArgumentException("请指定已安装的本地 cdb.exe 完整路径");
                        cdb = Path.GetFullPath(value); break;
                    default: throw new ArgumentException("未知参数 " + op);
                }
            }
            if (!OperatingSystem.IsWindows()) { Console.Error.WriteLine("实时检测需要 Windows，请用 --self-test 运行离线验证。"); return 2; }
            var r = new Report { Days = days };
            using (var id = WindowsIdentity.GetCurrent())
            {
                bool admin = new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
                r.Seen.Admin = admin;
                r.Coverage.Add(admin ? "当前用户已提升权限" : "普通权限运行，个别接口可能受限");
            }
            Console.WriteLine("1/4 读取 Windows 日志…");
            var events = Logs(r);
            Console.WriteLine("2/4 采集硬件、驱动与存储健康信息…");
            try { Inventory(r); } catch (Exception ex) { r.Gap("硬件采集未完成 " + ex.Message); }
            Console.WriteLine("3/4 检查本机转储…");
            try { Dumps(r, cdb); } catch (Exception ex) { r.Gap("转储采集未完成 " + ex.Message); }
            Console.WriteLine("4/4 关联事件并生成报告…");
            Analyze(events, r);
            var brief = Describe(r, false);
            Console.WriteLine(brief.Headline);
            Console.WriteLine(brief.Reason);
            Console.WriteLine("打开 report-zh.html 查看中文报告，或打开 report-en.html 查看英文报告。");
            try { Console.WriteLine("报告目录 " + Save(r, folder)); }
            catch { Console.WriteLine(Plain(brief, Appendix(r, false))); Console.WriteLine(Plain(Describe(r, true), Appendix(r, true))); throw; }
            return r.Gaps.Count > 0 ? 3 : 0;
        }
        catch (ArgumentException ex) { Console.Error.WriteLine(ex.Message + "\n" + Help); return 2; }
        catch (Exception ex) { Console.Error.WriteLine("执行失败 " + ex.Message); return 1; }
        finally
        {
            if (args.Length == 0 && OperatingSystem.IsWindows() && Environment.UserInteractive && !Console.IsInputRedirected)
            {
                try { Console.WriteLine("按 Enter 退出"); Console.ReadLine(); } catch (IOException) { }
            }
        }
    }

    static int Tests()
    {
        int passed = 0, failed = 0;
        var now = new DateTime(2026, 1, 31, 12, 0, 0, DateTimeKind.Utc);
        var start = now.AddHours(-1);
        long serial = 0;
        Ev E(string source, int id, int sec = 0, params (string k, string v)[] fields) =>
            new(start.AddSeconds(sec), source, id, ++serial, 2, fields.ToDictionary(x => x.k, x => x.v, StringComparer.OrdinalIgnoreCase));
        Ev K(int sec = 0, string code = "0", string button = "0") => E(KP, 41, sec, ("BugcheckCode", code), ("PowerButtonTimestamp", button));
        Ev W(string code, int sec = 6) => E(WER, 1001, sec, ("param1", code));
        Report R(params Ev[] events) { var r = new Report { Until = now }; Analyze(events, r); return r; }
        Incident I(params Ev[] events) => R(events).Incidents.Single();
        void Test(string name, Func<bool> f)
        {
            try { if (f()) { passed++; Console.WriteLine("PASS " + name); return; } }
            catch (Exception ex) { Console.Error.WriteLine(ex.ToString()); }
            failed++; Console.Error.WriteLine("FAIL " + name);
        }
        bool Throws(Action f) { try { f(); } catch (InvalidDataException) { return true; } return false; }
        string Binary(DateTime utc)
        {
            var bytes = new List<byte>();
            foreach (var t in new[] { utc.ToLocalTime(), utc })
                foreach (var n in new[] { t.Year, t.Month, (int)t.DayOfWeek, t.Day, t.Hour, t.Minute, t.Second, t.Millisecond })
                    bytes.AddRange(BitConverter.GetBytes((ushort)n));
            return Convert.ToHexString(bytes.ToArray());
        }
        var blank = K();
        Test("zero does not diagnose PSU", () => I(blank).Type.Contains("未明") && R(blank).Findings.Count == 0);
        Test("missing button", () => I(E(KP, 41)).Type.Contains("未明"));
        Test("invalid button", () => I(K(button: "not-a-number")).Type.Contains("未明"));
        Test("press after hang", () => I(K(button: "123")).Type.Contains("长按"));
        Test("zero padded", () => I(K(code: "000", button: "0x0")).Type.Contains("未明"));
        Test("wrong providers", () => R(E("Other", 41), E("Other", 86), E("Other", 8624), E("Other", 1001)).Counts.Count == 0);
        Test("PCIe 124", () => I(E(KP, 41, 0, ("BugcheckCode", "292"), ("BugcheckParameter1", "0x4"))).Direction.Contains("PCIe"));
        Test("124 unspecified", () => I(K(code: "292")).Direction.Contains("待核对"));
        Test("124 driver", () => I(W("0x00000124 (0x10, 0x2, 0, 0)")).Direction.Contains("驱动"));
        Test("EF is a process", () => I(K(code: "239")).Direction.Contains("进程"));
        Test("WER supplements zero", () => I(blank, E(EL, 6008, 3), W("0x00000050 (0x0, 1, 0, 0)")).Type.Contains("蓝屏"));
        Test("code conflict", () => I(K(code: "0x50"), W("0xEF")).Type.Contains("冲突"));
        Test("parameter conflict", () => I(E(KP, 41, 0, ("BugcheckCode", "292"), ("BugcheckParameter1", "0")), W("0x124 (4,0,0,0)")).Type.Contains("冲突"));
        Test("same record", () => I(blank, blank).Sources.Length == 1);
        Test("rapid boots", () => R(E(KG, 12, -1), K(), E(KG, 12, 30), K(31)).Incidents.Count == 2);
        Test("two 41 without boot", () => R(K(), K(25)).Incidents.Count == 2);
        Test("old records", () => R(E("disk", 7, -31 * 86400), K()).Findings.Count == 0);
        Test("future records", () => R(K(8000)).Incidents.Count == 0);
        Test("volmgr not hardware", () => R(E("volmgr", 46), blank).Findings.Single().Area == "转储");
        Test("no fabricated time", () => I(E("disk", 153, -3), blank).Before.Length == 0);
        Test("invalid binary", () => Shutdown(E(EL, 6008, 1, ("Binary", new string('z', 64)))) == null);
        Test("verified shutdown", () => Shutdown(E(EL, 6008, 1, ("Binary", Binary(start.AddHours(-10))))) == start.AddHours(-10));
        Test("late boot timing", () => I(E("disk", 153, -3602), E("disk", 51, -30), blank, E(EL, 6008, 3, ("Binary", Binary(start.AddHours(-1))))).Before.Single().Contains("153"));
        Test("bad thermal", () => !I(E(KP, 86)).Type.StartsWith("热保护"));
        Test("thermal", () => I(E(KP, 86, 0, ("ThermalZoneDeviceInstance", "TZ"), ("ShutdownTime", start.ToString("o"))), K(1)).Type.StartsWith("热保护"));
        Test("corrected PCIe flood", () => R(Enumerable.Range(1, 30).Select(i => E(WH, 17, i)).ToArray()).Findings.Single().Level == "复核");
        Test("memory no result", () => R(E(MEM, 1202)).Findings.Count == 0);
        Test("memory fail and subsequent pass", () => R(E(MEM, 1202, 0, ("CompletionType", "Fail")), E(MEM, 1201, 5, ("CompletionType", "Pass"))).Findings.Single().Level == "复核");
        Test("memory result conflict", () => Memory(E(MEM, 1201, 0, ("CompletionType", "Pass"), ("NumBadPages", "1"))) == "字段冲突");
        string xml = $"<Event xmlns='urn:test'><System><Provider Name='{MEM}'/><EventID>1202</EventID><TimeCreated SystemTime='{start:o}'/></System><UserData><Results xmlns='urn:other'><CompletionType>Fail</CompletionType></Results></UserData></Event>";
        Test("UserData XML", () => R(Parse(xml)).Findings.Single().Level == "优先");
        Test("no history votes", () => R(Enumerable.Range(1, 15).Select(i => K(-i * 3600)).Append(Parse(xml)).ToArray()).Findings.Single().Area == "内存子系统");
        Test("EventData XML", () => Stop(Parse(xml.Replace(MEM, KP).Replace("1202", "41").Replace("UserData", "EventData").Replace("<Results xmlns='urn:other'><CompletionType>Fail</CompletionType></Results>", "<Data Name='BugcheckCode'>292</Data>"))).Code == 292);
        Test("unreadable is not healthy", () => { var r = R(); r.Gap("denied"); return r.Summary.Contains("不完整"); });
        Test("storage warning level", () => R(E("stornvme", 129) with { Level = 3 }).Counts["存储"] == 1);
        Test("NVMe 128-bit counter", () => { var b = new byte[512]; b[170] = 1; var r = R(); Nvme(b, "D", r); return r.Findings.Single().Level == "优先" && r.Hardware.Single().Contains(BigInteger.Pow(2, 80).ToString()); });
        Test("NVMe blank", () => Throws(() => Nvme(new byte[512], "D", R())));
        Test("NVMe short", () => Throws(() => NvmePage(new byte[100], 100)));
        Test("NVMe descriptor", () => { var b = new byte[560]; b[0] = b[4] = 48; b[8] = 3; b[12] = 2; b[24] = 40; b[29] = 2; b[48] = 5; return NvmePage(b, 560)[0] == 5; });
        Test("ATA little endian", () => { var a = new byte[512]; a[2] = 197; a[7] = 1; a[8] = 1; return Ata(a) == "197=257"; });
        Test("battery invalid", () => { var r = R(); InventoryRow("""{"K":"Battery","V":{"Design":0,"Full":10}}""", r); return r.Gaps.Count == 1; });
        Test("dump 64", () => { var b = new byte[96]; Encoding.ASCII.GetBytes("PAGEDU64").CopyTo(b, 0); b[56] = 36; b[57] = 1; b[64] = 4; var d = Header("x", now, b); return d.Code == 292 && d.Args[0] == 4; });
        Test("dump 32", () => { var b = new byte[60]; Encoding.ASCII.GetBytes("PAGEDUMP").CopyTo(b, 0); b[40] = 80; b[44] = 5; var d = Header("x", now, b); return d.Code == 80 && d.Args[0] == 5; });
        Test("dump truncated", () => Throws(() => Header("x", now, Encoding.ASCII.GetBytes("PAGEDU64"))));
        Test("no MDMP guessing", () => Header("x", now, Encoding.ASCII.GetBytes("MDMPxxxx")).Code == null);
        Test("HTML escaping", () => !Html(Describe(R(), true) with { Headline = "<script>alert(1)</script>" }).Contains("<script>"));
        Test("report roundtrip", () => { var r = R(K(code: "292")); using var d = JsonDocument.Parse(JsonSerializer.Serialize(r, JsonOptions)); return d.RootElement.GetProperty("Incidents").GetArrayLength() == 1 && JsonSerializer.Serialize(r).Contains("0x124"); });
        Test("parameter 2 conflict", () => I(E(KP, 41, 0, ("BugcheckCode", "122"), ("BugcheckParameter2", "0xc000000e")), W("0x7a (0,0xc0000001,0,0)")).Type.Contains("冲突"));
        Test("stale boot does not connect distant events", () => R(E(KG, 12, -7200), K(), W("0x50", 480)).Incidents.Count == 2);
        Test("thermal future log", () => R(E(KP, 86, 0, ("ThermalZoneDeviceInstance", "TZ"), ("ShutdownTime", start.AddHours(2).ToString("o")))).Findings.Count == 0);
        Test("unreasonable stop code", () => R(K(code: "0x100000000")).Gaps.Count > 0);
        Test("untrusted history edge", () => R(K(-30 * 86400 + 3599), E(EL, 6008, -30 * 86400 + 3601)).Incidents.Count == 0);
        Test("contexts remain bounded", () => I(E("disk", 153, -1850), K(), E(EL, 6008, 2, ("Binary", Binary(start.AddSeconds(-30))))).Before.Length == 0);
        Test("overwritten dump not linked", () =>
        {
            var r = new Report { Until = now };
            r.Dumps.Add(new Dump("same", now, "PAGEDU64", 80, new ulong[4], Array.Empty<string>()));
            Analyze(new[] { K(code: "80"), E(WER, 1001, 4, ("param1", "0x50"), ("param2", "same")) }, r);
            return r.Incidents.Single().Facts.Any(t => t.Contains("时间不符"));
        });
        Test("corrected CPER takes precedence", () =>
        {
            var a = new byte[208]; Encoding.ASCII.GetBytes("CPER").CopyTo(a, 0);
            Array.Fill(a, (byte)255, 6, 4); a[10] = 1; a[12] = 2; a[20] = 208; a[128] = 200; a[132] = 8;
            new Guid("d995e954-bbc1-430f-ad91-b44dcb3c6f35").ToByteArray().CopyTo(a, 144);
            string c = Cper(Convert.ToHexString(a));
            return c == "已纠正 · PCIe" && !Severe(E(WH, 18, 0, ("CPER", c)));
        });
        Test("malformed CPER", () => Cper(new string('F', 420)) == "记录结构未识别");
        Test("unresolved WHEA", () => R(E(WH, 1, 0, ("CPER", "记录结构未识别"))).Gaps.Count == 1);
        Test("disk unknown health disclosed", () => { var r = R(); InventoryRow("""{"K":"Disk","V":{"Health":"Unknown","Id":"1"}}""", r); return r.Gaps.Count > 0; });
        Test("disk ambiguous", () => { var r = R(); InventoryRow("""{"K":"Disk","V":{"Health":"Healthy","Id":"2","Bus":"NVMe","Number":null}}""", r); return r.Gaps.Count == 1 && r.Findings.Count == 0; });
        Test("invalid SMART spare", () => { var b = new byte[512]; b[3] = 255; return Throws(() => Nvme(b, "D", R())); });
        Test("prioritize outstanding problems", () => { var r = R(); r.Add(Issue.Device, "复核", "a", "1", "1"); r.Add(Issue.Memory, "优先", "b", "2", "2"); var t = Describe(r, true); return t.Tone == Tone.Urgent && t.Headline.Contains("memory"); });
        Test("ATA distinct devices", () => { var r = R(); foreach (var n in new[] { "IDE-A", "IDE-B" }) InventoryRow(JsonSerializer.Serialize(new { K = "Predict", V = new { InstanceName = n, PredictFailure = true } }), r); return r.Findings.Count == 2; });
        Test("no empty WER diagnostic", () => R(E(WER, 1001, 3, ("param1", "n/a"))).Gaps.Count > 0);
        Test("case insensitive source", () => R(E("DISK", 7)).Findings.Any(x => x.Level == "优先"));
        Test("XML invalid date", () => Throws(() => Parse(xml.Replace(start.ToString("o"), "broken"))));
        Test("nonfatal controller hints", () => R(E("other-device", 129)).Findings.Count == 0);
        Test("controller log alone", () => { var b = new byte[512]; b[176] = 5; var r = R(); Nvme(b, "A", r); return r.Findings.Count == 0; });
        Test("SMART counter truncation", () => Throws(() => Ata(new byte[25])));
        Test("malformed NVMe offset", () => { var b = new byte[560]; b[0] = b[4] = 48; b[8] = 3; b[12] = 2; b[24] = 41; b[29] = 2; return Throws(() => NvmePage(b, 560)); });
        Test("dump short header", () => Header("q", now, new byte[4]).Code == null);
        Test("CDB and report data privacy", () => { var r = R(); r.Devices["device-sensitive-key"] = "device"; return !JsonSerializer.Serialize(r).Contains("device-sensitive-key"); });
        Test("sleep transition", () => I(E(KP, 41, 0, ("SleepInProgress", "1"))).Facts.Any(f => f.Contains("睡眠")));
        Test("recent storage correlation", () => I(E("disk", 153, -41), E("stornvme", 129, -59), K(), E(EL, 6008, 2, ("Binary", Binary(start.AddSeconds(-30))))).Direction.Contains("存储"));
        Test("named dump provides PCIe subtype", () =>
        {
            var r = new Report { Until = now }; r.Dumps.Add(new Dump("matched.dmp", start, "PAGEDU64", 292, new ulong[] { 4, 0, 0, 0 }, Array.Empty<string>()));
            Analyze(new[] { K(code: "292"), E(WER, 1001, 4, ("param1", "0x124"), ("param2", "matched.dmp")) }, r);
            return r.Incidents.Single().Direction.Contains("PCIe");
        });
        Test("single storage burst not overinterpreted", () => !I(E("disk", 153, -40), E("disk", 153, -37), K(), E(EL, 6008, 2, ("Binary", Binary(start.AddSeconds(-30))))).Direction.Contains("存储"));
        Test("stale SMART independent", () => { var r = R(K()); var a = new byte[512]; a[160] = 1; Nvme(a, "D", r); return r.Findings.Any(f => f.Level == "优先") && r.Incidents.Single().Type.Contains("未明"); });
        Test("incompatible dump parameters", () =>
        {
            var r = new Report { Until = now }; r.Dumps.Add(new Dump("same", start, "PAGEDU64", 292, new ulong[] { 4, 0, 0, 0 }, Array.Empty<string>()));
            Analyze(new[] { K(code: "292"), E(WER, 1001, 4, ("param1", "0x124 (0,0,0,0)"), ("param2", "same")) }, r);
            return r.Incidents.Single().Direction.Contains("分歧");
        });
        ReportTests(Test);
        Console.WriteLine($"Tests: {passed} passed, {failed} failed");
        return failed == 0 ? 0 : 1;
    }
}
