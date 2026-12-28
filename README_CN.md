# HardwareDiagnosticsTool · Windows 电脑检查工具

**简体中文** · [English](README.md) · [下载正式版](https://github.com/swyongqiang1-stack/HardwareDiagnosticsTool/releases/latest)

电脑突然重启、关机或蓝屏后，运行一次就能查看**发生了什么、最近是否重复出现、下一步先查什么**。程序会把相关的 Windows 日志、硬盘健康数据和故障文件整理成中英文报告。

## 下载和运行

1. 打开 [Releases](https://github.com/swyongqiang1-stack/HardwareDiagnosticsTool/releases)，在 **Assets** 中下载 `HardwareDiagnosticsTool.exe`。Windows 10 / 11 x64 可直接运行，无需另装 .NET。
2. 双击程序，默认检查最近 30 天。若报告提示权限受限，可右键选择“以管理员身份运行”再检查一次。
3. 打开窗口末尾显示的报告目录，先看 **`report-zh.html`**。程序会在桌面创建 `HardwareDiag-…` 文件夹，写入失败时依次尝试“文档”和临时目录。

> 本文介绍 `main` 分支的 2.2 功能。若正式版还没有下方的双语报告或复制按钮，可到 [Actions](https://github.com/swyongqiang1-stack/HardwareDiagnosticsTool/actions/workflows/build.yml) 打开最近一次成功的 `main` 构建，在 **Artifacts** 下载 `HardwareDiagnosticsTool-win-x64`，解压后运行。

## 怎样看报告

先看顶部结论和“接下来怎么做”，再看“检查发现”和相关日期。例如，Windows 可能在下次开机时才记录上次异常关机。报告会区分日志记录时间和可估算的关机时间。

每次检查会生成五个文件。

- **网页报告** · `report-zh.html` 和 `report-en.html`，用浏览器打开。
- **纯文本报告** · `report-zh.txt` 和 `report-en.txt`，方便复制和转发。
- **详细记录** · `report.json`，用于核对原始读数和未完成的检查。

### 发给 AI 或技术人员分析

在网页底部找到“供 AI 分析的关键信息”，点击**复制关键信息**。也可以复制纯文本报告末尾两条分隔线之间的内容。这里汇总了设备型号、驱动版本、硬盘健康数据、异常时间线、事件编号和未能读取的项目。

复制按钮只把文字放到本机剪贴板。分享前请检查设备信息和应用名称。`report.json` 可能包含本机文件路径，建议保留在本机。

### 结果能说明什么

异常关机记录只能说明 Windows 上次没有正常关机。单凭这条记录无法判定电源损坏。工具会读取已有的内存测试结果，不会主动测试内存、主板或电源。没有找到记录也不能排除故障。

## 命令行（可选）

在 EXE 所在目录打开 PowerShell。以下命令检查最近 7 天，并将报告保存到指定目录下的新文件夹。

```powershell
.\HardwareDiagnosticsTool.exe --days 7 --out "$HOME\Reports"
```

- `--days` 接受 1 至 90 天。加上 `--no-pause` 可在完成后直接退出。
- 单独运行 `--help` 查看帮助，或用 `--self-test` 运行离线模拟测试。
- `--cdb` 接受本机可信的 Windows 调试器 `cdb.exe` 完整路径，最多分析最近 3 个转储文件。

退出码表示程序执行情况。**0** 表示完成，**1** 表示运行失败，**2** 表示参数或平台错误，**3** 表示已生成报告，但部分数据未能读取。

## 构建和发布（维护者）

在安装了 .NET 8 SDK 的 Windows 电脑上，从仓库根目录运行以下命令。

```powershell
dotnet publish HardwareDiagnosticsTool.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:PublishReadyToRun=true -o publish
.\publish\HardwareDiagnosticsTool.exe --self-test
```

- **提交到 `main`** 后，[工作流](.github/workflows/build.yml) 会编译、测试并保存 EXE 到 Actions 的 Artifacts。此步骤不会创建 GitHub Release。
- **发布新版本** 时，打开 [Build and Release exe](https://github.com/swyongqiang1-stack/HardwareDiagnosticsTool/actions/workflows/build.yml)，点击 **Run workflow**，选择 `main` 并输入未使用的三段版本号，如 `2.2.0` 或 `v2.2.0`。注意 `V2.2` 无效。测试通过后，工作流会创建标签和 Release，并上传 EXE。

## 许可证

[GNU GPL v3.0](LICENSE)
