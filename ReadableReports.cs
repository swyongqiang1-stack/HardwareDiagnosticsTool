// GPL-3.0
#nullable enable
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.Json;

namespace HardwareDiagnosticsTool;

internal static partial class Program
{
    // Render both languages from the same evidence. Never infer a diagnosis
    // from a translated Windows message or from the presence of a missing field.
    enum Issue { Heat, BadBlock, Drive, Memory, Hardware, Storage, Wear, Graphics, Device, Battery, Cpu, DumpFailure, Dump }
    enum Situation { Shutdown, Crash, Heat, Button, Conflict, Uncertain }
    enum Tone { Urgent, Review, Incomplete, Clear }

    sealed class Observations
    {
        public bool LogsLimited, Restricted;
        public bool? Admin;
        public int SsdRead, SsdClear, CpuLimits, AppErrors, FileErrors, DriveEvents;
        public DateTime? LastFile, LastDrive;
        public bool DiskIOOnly;

        public void CountEvents(List<Ev> recent)
        {
            foreach (var e in recent)
            {
                if (e.Is("Microsoft-Windows-Kernel-Processor-Power", 37)) CpuLimits++;
                if (e.Is("Application Error", 1000)) AppErrors++;
                if (e.Is("Ntfs", 55) || e.Is("Microsoft-Windows-Ntfs", 55))
                {
                    FileErrors++;
                    LastFile = e.At;
                }
                if (Kind(e) == "存储")
                {
                    DiskIOOnly = (DriveEvents == 0 || DiskIOOnly) && e.Is("disk", 51);
                    DriveEvents++;
                    LastDrive = e.At;
                }
            }
        }
    }

    sealed record Brief(bool English, Tone Tone, string Range, string Label, string Headline, string Reason,
        List<string> Actions, List<string> Observations, List<string> Dates, string Scope);

    static Brief Describe(Report r, bool en)
    {
        string L(string zh, string english) => en ? english : zh;
        string Date(DateTime t) => t.ToLocalTime().ToString(en ? "d MMM yyyy" : "yyyy年M月d日", Inv);
        string Number(int n, string one, string many) => $"{n} {(n == 1 ? one : many)}";
        var seen = r.Seen;
        var actions = new List<string>();
        var notes = new List<string>();
        var dates = new List<string>();
        var issues = r.Findings.Select(f => f.Code).ToHashSet();
        var urgent = r.Findings.Where(f => f.Level == "优先").Select(f => f.Code).ToHashSet();
        bool limited = seen.LogsLimited || r.Gaps.Count > 0;
        int total = r.Incidents.Count;
        bool unknown = total > 0 && r.Incidents.All(x => x.EventKind == Situation.Shutdown);
        int crashes = r.Incidents.Count(x => x.EventKind == Situation.Crash);
        int week = r.Incidents.Count(x => x.Logged >= r.Until.AddDays(-7));
        bool disk = issues.Overlaps(new[] { Issue.Storage, Issue.Wear, Issue.Drive, Issue.BadBlock });
        bool diskRisk = urgent.Contains(Issue.BadBlock) || urgent.Contains(Issue.Drive);
        var tone = urgent.Count > 0 ? Tone.Urgent : total > 0 || issues.Count > 0 || seen.AppErrors > 0 ? Tone.Review :
            limited ? Tone.Incomplete : Tone.Clear;
        string label = tone switch
        {
            Tone.Urgent => L("尽快处理", "Act promptly"),
            Tone.Review => L("建议检查", "Follow up"),
            Tone.Incomplete => L("检查不完整", "Limited results"),
            _ => L("未见明显异常", "No clear warning signs")
        };
        string range = Date(r.Since) + " – " + Date(r.Until);
        string trend = "";
        if (total > 0 && r.Days > 7 && !seen.LogsLimited)
            trend = week == 0 ? L("最近 7 天没有新增记录。", "No new incidents were recorded in the last 7 days.") :
                L($"最近 7 天有 {week} 次记录。", $"Records in the last 7 days: {week}.");
        string events = unknown ?
            L($"过去 {r.Days} 天有 {total} 次异常关机", $"{Number(total, "unexpected shutdown", "unexpected shutdowns")} in {Number(r.Days, "day", "days")}") :
            crashes == total && total > 0 ?
            L($"过去 {r.Days} 天有 {crashes} 次系统崩溃", $"{Number(crashes, "system crash", "system crashes")} in {Number(r.Days, "day", "days")}") :
            L($"过去 {r.Days} 天有 {total} 次关机或系统异常记录", $"{Number(total, "shutdown or crash incident", "shutdown or crash incidents")} in {Number(r.Days, "day", "days")}");
        string head, why;
        if (urgent.Contains(Issue.Heat))
        {
            head = L("电脑曾因过热而关机", "The computer shut down to prevent overheating");
            why = L("先检查散热，再运行大型程序。", "Check cooling before running demanding apps.");
        }
        else if (diskRisk)
        {
            head = L("硬盘出现警告，请先备份", "A drive reported a problem. Back up your files");
            why = urgent.Contains(Issue.BadBlock) ? L("Windows 发现磁盘上有读不出的区域。", "Windows reported a bad block on a drive.") :
                L("电脑记录了硬盘健康警告或无法恢复的读写错误。", "A drive reported a health warning or an unrecoverable read or write error.");
        }
        else if (urgent.Contains(Issue.Memory))
        {
            head = L("内存检查未通过", "A memory test failed");
            why = L("还无法确定是哪一个部件引起的。", "The test did not identify which part caused the problem.");
        }
        else if (urgent.Count > 0)
        {
            head = L("Windows 记录了严重的硬件错误", "Windows recorded a serious hardware error");
            why = L("请尽快检查电脑，现有记录无法单独确定要更换哪个部件。", "Have the computer checked soon. The records alone cannot identify a part to replace.");
        }
        else if (total > 0)
        {
            head = events;
            var explanation = unknown ? L("现有记录无法确定关机原因。", "The records do not establish the cause.") :
                L("下方列出了每次记录的情况。", "See the individual records below.");
            why = (trend + L("", " ") + explanation).Trim();
        }
        else if (disk)
        {
            head = L("建议检查存储设备", "Check your drives");
            why = L("发现磁盘相关记录，先确认涉及哪个设备。", "Check which drive the warning refers to before deciding what to repair.");
        }
        else if (issues.Count > 0 || seen.AppErrors > 0)
        {
            head = L("有情况值得留意", "Some records need a closer look");
            why = L("已读到的记录中没有明确的紧急硬件警告。", "The available records show no urgent hardware warning.");
        }
        else if (limited)
        {
            head = L("部分信息没能读取", "Some information was unavailable");
            why = L("已读到的记录中未见明显异常。", "No clear problem appeared in the available records.");
        }
        else
        {
            head = L("本次未发现明显异常", "No clear problem found");
            why = L("所查记录中没有异常关机或硬件故障的明确信号。", "The records reviewed show no clear sign of an unexpected shutdown or hardware failure.");
        }
        if (urgent.Count > 0 && total > 0) notes.Add((events + L("。", ". ") + trend).Trim());
        if (urgent.Contains(Issue.Heat)) actions.Add(L("如果机身仍发烫，先关机冷却。检查通风口和风扇。", "If the computer is still hot, shut it down and let it cool. Check the vents and fan."));
        if (disk)
        {
            actions.Add(L("先备份重要文件，再确认报错的是内置硬盘还是外接设备。", "Back up important files. Check whether the warning involved an internal or external drive."));
            if (issues.Contains(Issue.BadBlock) || issues.Contains(Issue.Drive))
                notes.Add(L("有硬盘健康或读写警告。请用厂商的检测工具核实。", "Use the drive manufacturer's diagnostic tool to check the drive warning."));
            if (issues.Contains(Issue.Wear))
                notes.Add(L("固态硬盘的估算写入寿命已用完，请安排检查和更换。", "A solid-state drive has reached its estimated write endurance. Plan a check and replacement."));
        }
        if (issues.Contains(Issue.Memory)) actions.Add(urgent.Contains(Issue.Memory) ?
            L("内存检查失败。保存工作后重新检测，若仍失败请送检。", "Save your work and repeat the failed memory test. Seek service if it fails again.") :
            L("内存检查曾失败，后来通过了。若再死机，请重新检测。", "A memory test failed and a later one passed. Test again if the computer freezes."));
        if (issues.Contains(Issue.Hardware)) actions.Add(urgent.Contains(Issue.Hardware) ?
            L("请把严重硬件错误的详细记录交给维修人员。", "Share the serious hardware error records with a technician.") :
            L("Windows 有硬件错误记录。若反复出现，请交给维修人员检查。", "Windows logged a hardware error. Ask a technician to check it if it recurs."));
        if (seen.Restricted && seen.Admin == false)
            actions.Add(L("右键点击检测程序，选择“以管理员身份运行”，再检查一次。", "Right-click the tool and select “Run as administrator” to retry the restricted checks."));
        if (total > 0 && !urgent.Contains(Issue.Heat))
            actions.Add(L("如果再次异常关机或死机，记下时间、当时的操作和屏幕提示。", "If the PC shuts down or freezes again, note the time, what you were doing and any on-screen message."));
        if (seen.AppErrors > 0 && total == 0 && issues.Count == 0)
            actions.Add(L("如果总是同一个应用退出，请先更新该应用。", "If the same app keeps closing, check for updates to that app."));
        if (issues.Contains(Issue.Cpu) && issues.Count == 1 && total == 0)
            actions.Add(L("如果电脑经常变慢，请检查电源设置和散热。", "If the computer often slows down, check its power settings and cooling."));
        if (issues.Contains(Issue.Graphics)) notes.Add(L("显卡驱动曾停止响应后恢复。如果经常黑屏，请检查显卡驱动。", "The display driver stopped responding and recovered. Check the driver if the screen keeps going black."));
        if (issues.Contains(Issue.Device)) notes.Add(L("有设备报告异常或被禁用，请在设备管理器中确认。", "A device reported a problem or was disabled. Check Device Manager."));
        if (issues.Contains(Issue.Battery)) notes.Add(L("电池充满后的容量低于原设计的八成。续航明显变短时可考虑更换。", "Full charge capacity is below 80% of the design value. Consider a replacement if battery life is short."));
        if (issues.Contains(Issue.DumpFailure)) notes.Add(L("Windows 曾无法保存故障详情。请确认系统盘有足够空间。", "Windows had trouble saving crash details. Check free space on the system drive."));
        if (issues.Contains(Issue.Dump)) notes.Add(L("找到可供维修人员分析的系统故障文件。", "A system error file is available for a technician to inspect."));

        if (seen.FileErrors + seen.DriveEvents > 0)
        {
            var records = new List<string>();
            if (seen.FileErrors > 0) records.Add(L($"{seen.FileErrors} 次文件系统错误", Number(seen.FileErrors, "file system error", "file system errors")));
            if (seen.DriveEvents > 0) records.Add(seen.DiskIOOnly ?
                L($"{seen.DriveEvents} 次磁盘读写异常", Number(seen.DriveEvents, "drive read or write error", "drive read or write errors")) :
                L($"{seen.DriveEvents} 条磁盘相关记录", Number(seen.DriveEvents, "drive event", "drive events")));
            string what = L("Windows 记录了 ", "Windows recorded ") + string.Join(L("和 ", " and "), records) + L("。", ".");
            if (!diskRisk && seen.SsdRead == seen.SsdClear && seen.SsdRead > 0 && !issues.Contains(Issue.Drive))
                what += L("固态硬盘本次没有发出健康警告，不能确定此前是哪块盘出错。",
                    " The SSD health checks showed no warning. These records do not confirm a drive failure.");
            notes.Insert(0, what);
        }
        else if (seen.SsdRead > 0 && seen.SsdClear == seen.SsdRead && !issues.Contains(Issue.Drive) && !diskRisk)
            notes.Add(L("本次检查的固态硬盘未报告健康警告。", "The SSD health checks showed no warnings."));
        if (seen.CpuLimits > 0) notes.Add(L($"系统记录了 {seen.CpuLimits} 条处理器降速提示，不能据此判断处理器损坏。",
            $"The computer limited processor speed ({Number(seen.CpuLimits, "record", "records")}). This alone does not show processor damage."));
        if (seen.AppErrors > 0) notes.Add(L($"应用程序意外退出 {seen.AppErrors} 次，未计入异常关机。",
            $"{Number(seen.AppErrors, "app crash", "app crashes")} recorded separately from shutdowns."));
        if (actions.Count == 0) actions.Add(limited ? L("重新运行检查，确认缺失的记录能否读取。", "Repeat the check to see if the missing records are available.") :
            tone == Tone.Clear ? L("目前无需特别处理。", "No special action is indicated.") :
            L("留意是否反复出现同样的症状。", "Watch for the same symptom recurring."));
        foreach (var x in r.Incidents.Take(5))
        {
            string description = x.EventKind switch
            {
                Situation.Shutdown => L("异常关机，原因未明", "Unexpected shutdown, cause unknown"),
                Situation.Heat => L("过热保护关机", "Shutdown due to overheating"),
                Situation.Button => L("有长按电源键的记录，无法判断此前是否死机", "Power button held down. A prior freeze is possible"),
                Situation.Conflict => L("记录不一致，原因待查", "Conflicting records, cause unknown"),
                Situation.Crash => L("Windows 发生系统崩溃", "Windows crashed"),
                _ => L("温度记录不完整，无法确认是否过热关机", "Incomplete temperature record. Overheating is unconfirmed")
            };
            if (x.SleepTransition) description += L("。当时电脑可能正在睡眠或唤醒过程中。", ". The PC may have been entering or leaving sleep.");
            string stamp = (x.EstimatedShutdown ?? x.Logged).ToLocalTime().ToString("yyyy-MM-dd HH:mm", Inv);
            dates.Add((x.EstimatedShutdown.HasValue ? L("约 ", "Around ") : L("记录于 ", "Logged ")) + stamp + "   " + description);
        }
        if (total > 5) dates.Add(L("仅列出最近 5 次，完整记录保存在技术文件中。", "Only the latest five entries are shown. The technical file contains the complete list."));
        if (seen.LastFile is DateTime file) dates.Add(Date(file) + L("  最近一次文件系统错误", "   Last file system error"));
        if (seen.LastDrive is DateTime drive) dates.Add(Date(drive) + L("  最近一次磁盘相关记录", "   Last drive event"));
        var scope = new List<string>();
        if (seen.LogsLimited) scope.Add(L("部分时间段或日志没有完整读到。", "Some dates or event logs could not be fully checked."));

        if (seen.Restricted) scope.Add(L("权限受限，部分故障文件无法读取。", "Access to some system error files was denied."));
        if (r.Gaps.Count > 0 && !seen.LogsLimited && !seen.Restricted) scope.Add(L("部分信息无法读取，检查结果有限。", "Some information was unavailable, limiting this check."));
        scope.Add(L("本次未直接测试内存、主板或电源。", "Memory, the motherboard and the power supply were not directly tested."));
        return new(en, tone, range, label, head, why, actions, notes, dates, string.Join(L("", " "), scope));
    }


    static string Plain(Brief b, string appendix = "")
    {
        string L(string zh, string en) => b.English ? en : zh;
        var s = new StringBuilder();
        s.AppendLine(L("电脑检查报告", "Computer health report")).AppendLine(b.Range);
        s.AppendLine().AppendLine($"[{b.Label}] {b.Headline}").AppendLine(b.Reason);
        void Section(string heading, List<string> lines, bool numbered = false)
        {
            if (lines.Count == 0) return;
            s.AppendLine().AppendLine(heading);
            for (int i = 0; i < lines.Count; i++) s.AppendLine((numbered ? $"{i + 1}. " : "• ") + lines[i]);
        }
        Section(L("接下来怎么做", "What to do next"), b.Actions, true);
        Section(L("检查发现", "What we found"), b.Observations);
        Section(L("相关日期（本机时间）", "Key dates (local time)"), b.Dates);
        s.AppendLine().AppendLine(L("检查范围", "Scope")).AppendLine(b.Scope);
        if (appendix.Length > 0)
        {
            s.AppendLine().AppendLine(L("供 AI 分析的关键信息", "Key data for AI analysis"));
            s.AppendLine(L("分享前请核对设备信息和应用名称。只需复制下方两条分隔线之间的内容。", "Check device details and app names before sharing. Copy the text between the two markers."));
            s.AppendLine("--- BEGIN DIAGNOSTICS ---").AppendLine(appendix).AppendLine("--- END DIAGNOSTICS ---");
        }
        return s.ToString();
    }

    // Only this fixed script is allowed by the offline report. Untrusted data
    // stays in the escaped textarea, never in the script or a network request.
    const string CopyScript = """
    (() => {
      const button = document.getElementById('copy');
      if (!button) return;
      const text = document.getElementById('evidence');
      const status = document.getElementById('copy-result');
      button.hidden = false;
      button.addEventListener('click', async () => {
        try {
          await navigator.clipboard.writeText(text.value);
          status.textContent = button.dataset.ok;
        } catch {
          document.getElementById('raw').open = true;
          text.focus();
          text.select();
          status.textContent = button.dataset.manual;
        }
      });
    })();
    """;

    static string Html(Brief b, string appendix = "")
    {
        string L(string zh, string en) => b.English ? en : zh;
        string E(string value) => WebUtility.HtmlEncode(value);
        string title = L("电脑检查报告", "Computer health report");
        string lang = L("zh-CN", "en");
        string Section(string name, List<string> lines, bool ordered = false)
        {
            if (lines.Count == 0) return "";
            string tag = ordered ? "ol" : "ul";
            var list = string.Concat(lines.Select(x => "<li>" + E(x) + "</li>"));
            return $"<section><h2>{E(name)}</h2><{tag}>{list}</{tag}></section>";
        }
        var extra = b.Dates.Count == 0 ? "" : $"<details><summary>{L("查看相关日期（本机时间）", "View key dates (local time)")}</summary>" +
            string.Concat(b.Dates.Select(x => "<p>" + E(x) + "</p>")) + "</details>";
        string script = CopyScript.Replace("\r\n", "\n");
        string hash = Convert.ToBase64String(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(script)));
        string appendixBlock = appendix.Length == 0 ? "" : $$"""
        <section class="appendix">
          <div class="tools">
            <h2>{{L("供 AI 分析的关键信息", "Key data for AI analysis")}}</h2>
            <button type="button" hidden id="copy" data-ok="{{L("已复制诊断资料", "Diagnostic data copied")}}"
              data-manual="{{L("已选中，请按 Ctrl+C 或使用系统复制功能", "Text selected. Press Ctrl+C or use your device’s Copy command.")}}">{{L("复制关键信息", "Copy key data")}}</button>
          </div>
          <p>{{L("仅复制到本机剪贴板。分享前请核对设备信息和应用名称。", "Copies to your clipboard only. Check device details and app names before sharing.")}}</p>
          <output id="copy-result" role="status" aria-live="polite"></output>
          <details id="raw">
            <summary>{{L("查看或手动复制诊断资料", "Review or select the diagnostic data")}}</summary>
            <textarea id="evidence" readonly spellcheck="false" aria-label="{{L("诊断资料", "Diagnostic data")}}">{{E(appendix)}}</textarea>
          </details>
          <pre>{{E(appendix)}}</pre>
        </section>
        <script>{{script}}</script>
        """;
        return $$"""
        <!doctype html>
        <html lang="{{lang}}">
        <head>
          <meta charset="utf-8">
          <meta name="viewport" content="width=device-width, initial-scale=1">
          <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{{hash}}'; base-uri 'none'; form-action 'none'">
          <title>{{title}}</title>
          <style>
          *{box-sizing:border-box}
          body{margin:0;background:#f1f4f7;color:#182f43;font:16px/1.6 "Segoe UI","Microsoft YaHei",system-ui,sans-serif}
          main{max-width:800px;margin:32px auto;padding:32px 44px;background:white;border:1px solid #dde5eb;border-radius:16px}
          header,footer{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:6px 20px}
          header{font-weight:650;margin-bottom:23px}time,footer{font-size:13px;color:#4e6374;font-weight:400}
          article{border-left:4px solid var(--accent);background:var(--wash);padding:17px 22px;border-radius:0 9px 9px 0}
          .Review{--accent:#975004;--wash:#fff6e6}.Urgent{--accent:#ab2730;--wash:#fff0ee}
          .Clear{--accent:#14634d;--wash:#eaf7f1}.Incomplete{--accent:#385671;--wash:#edf3fa}
          strong{color:var(--accent);font-size:14px}h1{font-size:clamp(22px,4vw,30px);line-height:1.32;margin:4px 0 7px}
          h2{font-size:18px;margin:22px 0 9px}p{margin:0}section{margin:0 1px}
          ol,ul{margin:0;padding-left:23px}li{padding-left:4px;margin:7px 0;overflow-wrap:anywhere}
          li::marker{font-weight:700;color:#15605e}ul{color:#344e61}ul li::marker{color:#718795}
          details{border-top:1px solid #dce4ea;margin:20px 0 12px;padding:13px 0 0;font-size:14px}
          summary{font-weight:600;color:#14585d;cursor:pointer}details p{margin-top:8px;white-space:pre-wrap}
          footer{margin-top:15px;line-height:1.65}footer small{letter-spacing:.3px}
          @media(max-width:820px){main{margin:0;border:0;border-radius:0;padding:24px 5vw}article{padding:14px 16px}body{background:white} }
          @media print{body{background:white;font-size:11pt}main{padding:0;margin:0;border:0}details,li{break-inside:avoid} }
          .appendix{margin-top:20px;padding:16px 18px;border-radius:10px;background:#f1f6fa;font-size:14px}
          .tools{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px}
          .tools h2{margin:0;font-size:17px}.appendix p{margin:8px 0;color:#435b6c}
          .appendix details{margin:10px 0 0;padding-top:10px}.appendix button{background:#105c60;color:white;border:0;border-radius:6px;font:inherit;font-weight:600;padding:9px 15px;cursor:pointer}
          .appendix button:hover{background:#0a4548}.appendix output{font-weight:600;color:#115e54}
          textarea{width:100%;height:20rem;margin-top:12px;resize:vertical;padding:12px;border:1px solid #becfd8;border-radius:6px;background:white;color:#142c40;font:13px/1.6 Consolas,monospace;overflow-wrap:anywhere}
          pre{display:none}
          @media print{.appendix{break-before:page}.appendix details,.appendix button,output{display:none}pre{display:block;white-space:pre-wrap;overflow-wrap:anywhere;font:9pt/1.4 monospace} }
          </style>
        </head>
        <body><main>
          <header>{{title}}<time>{{E(b.Range)}}</time></header>
          <article class="{{b.Tone}}">
            <strong>{{E(b.Label)}}</strong>
            <h1>{{E(b.Headline)}}</h1>
            <p>{{E(b.Reason)}}</p>
          </article>
          {{Section(L("接下来怎么做", "What to do next"), b.Actions, true)}}
          {{Section(L("检查发现", "What we found"), b.Observations)}}
          {{extra}}
          <footer><p>{{E(b.Scope)}}</p><small>HardwareDiagnosticsTool 2.2</small></footer>
          {{appendixBlock}}
        </main></body>
        </html>
        """;
    }

    static (string Name, string Content)[] Exports(Report r)
    {
        var zh = Describe(r, false);
        var en = Describe(r, true);
        string zhData = Appendix(r, false), enData = Appendix(r, true);
        return new[]{
            ("report-zh.html",Html(zh,zhData)),("report-en.html",Html(en,enData)),
            ("report-zh.txt",Plain(zh,zhData)),("report-en.txt",Plain(en,enData)),
            ("report.json",JsonSerializer.Serialize(r,JsonOptions))
        };
    }
}

