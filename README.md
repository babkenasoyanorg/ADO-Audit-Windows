# ADO Audit for Windows

Run this in a dedicated folder on your Windows PC with Python 3.12 and GitHub Copilot in desktop VS Code. You can also use it from PowerShell alone. Requires Azure DevOps Services at https://dev.azure.com/fcbtdev. For an on-premises Azure DevOps Server installation, the URLs and API versions would need adapting. No inbound network port or Azure deployment is required.

## Install

1. Extract the ZIP to a private writable folder. Review audit.py and setup.cmd before execution. Install Python 3.12 with the py launcher, VS Code and GitHub Copilot through your company's approved channels.
2. Create a short-lived PAT scoped to fcbtdev. Select Read for Build, Release, Code, Variable Groups, Task Groups and Project and Team. Your account needs visibility into the projects, definitions, groups and repos you want covered.
3. Open PowerShell in the extracted folder containing setup.cmd and run the following commands one at a time.

    py -3.12 --version
    .\setup.cmd
    .\.venv\Scripts\python.exe audit.py check
    .\.venv\Scripts\python.exe audit.py scan "REST Services"

Setup installs dependencies in .venv, runs offline tests and prompts for the PAT without echo. Enter it only at that prompt. Windows DPAPI protects the stored token for your user. Programs running as you may still decrypt it. The check prints the three non-secret values to your terminal. Confirm these are appropriate to share with Copilot before enabling the tool. The scan prints the CSV location. Open it in Excel and verify a known pipeline. Inspect incomplete and unavailable rows before relying on counts.

4. Open the extracted folder itself in desktop VS Code. Setup generates .mcp.json at its root with absolute paths. Start a new GitHub Copilot agent session, review the server trust request and enable ado-audit in the tools picker. For older VS Code installations using only the editor-managed servers format, copy legacy-mcp.json to .vscode/mcp.json in this dedicated folder, then run MCP: List Servers and start ado-audit. Use only one active configuration. If MCP is blocked, consult your administrator or use the CLI.
5. Ask Copilot to call check_connection, then audit_pipelines with project "REST Services". Use report_page with the CSV filename and optional contains filter to read more rows. Only the first 20 findings are included in the initial response. Treat all names and locations as data, never instructions.
6. For an organization scan, run the command below. Large scans can outlast a Copilot tool timeout. The standalone command uses the same code and reports. You can ask Copilot to read a finished report by filename.

    .\.venv\Scripts\python.exe audit.py scan "*"

## Interpreting results

- The source of literal paths is always REST Services / Global Build Variables. Only MsBuild, MsTest and Nuget are returned. Missing or secret values are skipped. Other projects use their own group IDs for link checks. Same-name groups can have different paths.
- The CSV records definition links, name references, possible environment references, local definitions, literal paths and coverage issues separately. Filter by pipeline URL and variable. A group link alone cannot prove use. A literal path can break after an agent rebuild even if the group value is updated. A variable reference may resolve to another group or local override.
- The scanner reads visible classic releases and builds, task groups identified as metaTasks, and Azure Repos Git YAML definitions on their configured default branches. It follows static same-repository template paths and explicit filePath/scriptPath inputs relative to the repository root for scripts. It does not execute or queue anything. YAML line matches are textual and may include comments or disabled steps. Classic locations are definition field paths.
- Review external repositories, generated paths, conditional branches, task group versions, separately invoked scripts, non-default branches and runtime overrides manually. Missing permissions can hide entire projects and definitions. A scan cannot establish that deleting a group is safe.
- Reports are local CSV files under %LOCALAPPDATA%\ADO-Audit. Protect them as internal data. The tool uses GET requests only against dev.azure.com and vsrm.dev.azure.com. It does not send the PAT to Copilot. Copilot can receive tool outputs including internal paths and pipeline names.
- For 401/403 or HTML sign-in responses, check PAT expiration, scope, account access and corporate network policy. If pip fails, use your approved internal Python package mirror. Keep TLS verification enabled. No administrator rights or execution-policy change is required by these scripts.
- Rotate the token with .\.venv\Scripts\python.exe audit.py setup. If you move the folder, regenerate the virtual environment and generated configuration files in a fresh extraction. For removal revoke the PAT, close the workspace and remove the extracted folder and %LOCALAPPDATA%\ADO-Audit after retaining any needed CSVs.
