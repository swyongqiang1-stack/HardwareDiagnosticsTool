# HardwareDiagnosticsTool · Windows PC diagnostics

**English** · [简体中文](README_CN.md) · [Download the latest release](https://github.com/swyongqiang1-stack/HardwareDiagnosticsTool/releases/latest)

After an unexpected restart, shutdown or blue screen, check **what happened, whether it happened again and what to try first**. One scan combines Windows events, drive health readings and crash file details into reports in English and Simplified Chinese.

## Download and run

1. Open [Releases](https://github.com/swyongqiang1-stack/HardwareDiagnosticsTool/releases) and download `HardwareDiagnosticsTool.exe` under **Assets**. The Windows 10 / 11 x64 build includes the .NET runtime.
2. Double-click the EXE to check the last 30 days. If the report mentions restricted access, right-click the EXE and choose **Run as administrator** to scan again.
3. Open **`report-en.html`** in the folder shown at the end of the scan. The console prompts are in Chinese. Look for `HardwareDiag-…` on your desktop. If the tool cannot write there, it tries Documents and then the temporary folder.

> This guide covers version 2.2 on `main`. If the latest release lacks bilingual reports or the copy button, open the latest successful `main` build in [Actions](https://github.com/swyongqiang1-stack/HardwareDiagnosticsTool/actions/workflows/build.yml). Under **Artifacts**, download `HardwareDiagnosticsTool-win-x64` and extract the archive before running the EXE.

## Read the report

Start with the summary and **What to do next**, then review **What we found** and the dates. Windows may log an unexpected shutdown at the next startup. When an estimate is available, the report distinguishes the shutdown time from the time Windows logged it.

Each scan writes five files.

- **Browser reports** · `report-zh.html` and `report-en.html` open in your browser.
- **Plain text** · `report-zh.txt` and `report-en.txt` are easy to copy or forward.
- **Detailed records** · `report.json` contains readings and details of incomplete checks.

### Share evidence with AI or a technician

At the bottom of the browser report, find **Key data for AI analysis** and select **Copy key data**. In the text report, copy the section between the two markers at the end. It includes device models, driver versions, drive health, an incident timeline, event IDs and gaps in data collection.

The button only copies text to your clipboard. Review device details and app names before sharing. Keep `report.json` local because it may include file paths.

### What the results mean

An unexpected shutdown record indicates that Windows did not shut down cleanly. That alone cannot identify a faulty power supply. The tool reads existing memory test results without directly testing RAM, the motherboard or the power supply. Missing records cannot rule out a fault.

## Command line (optional)

Open PowerShell in the folder containing the EXE. This command checks the last seven days and writes the reports to a new folder under the specified directory.

```powershell
.\HardwareDiagnosticsTool.exe --days 7 --out "$HOME\Reports"
```

- `--days` accepts 1 to 90 days. Add `--no-pause` to exit automatically.
- Run `--help` or `--self-test` on its own for usage information or offline tests.
- `--cdb` takes the full path to a trusted local Windows debugger, `cdb.exe`, to analyze up to three recent crash dumps.

Exit codes describe the scan. **0** means completed, **1** means execution failed, **2** indicates invalid arguments or an unsupported platform, and **3** means reports were saved with gaps in data collection.

## Build and release (maintainers)

From the repository root on Windows with the .NET 8 SDK installed, run the following commands.

```powershell
dotnet publish HardwareDiagnosticsTool.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:PublishReadyToRun=true -o publish
.\publish\HardwareDiagnosticsTool.exe --self-test
```

- **Push to `main`** to run the [workflow](.github/workflows/build.yml). It builds and tests the EXE, then saves it under Artifacts in Actions without creating a GitHub Release.
- **Publish a new version** by opening [Build and Release exe](https://github.com/swyongqiang1-stack/HardwareDiagnosticsTool/actions/workflows/build.yml) and selecting **Run workflow**. Choose `main` and enter an unused three-part version such as `2.2.0` or `v2.2.0`. The workflow rejects `V2.2`. After the tests pass, it creates the tag and GitHub Release and attaches the EXE.

## License

[GNU GPL v3.0](LICENSE)
