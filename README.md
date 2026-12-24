<div align="center">

<img src="docs/images/banner-en.png" alt="VibeAmbulance: first aid for your Windows PC after AI coding agents">

**English** · [Русский](README.ru.md)

[![Build](https://github.com/VRO-platform/VibeAmbulance/actions/workflows/build.yml/badge.svg)](https://github.com/VRO-platform/VibeAmbulance/actions/workflows/build.yml)
[![Release](https://img.shields.io/github/v/release/VRO-platform/VibeAmbulance)](https://github.com/VRO-platform/VibeAmbulance/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
![Windows 10 and 11](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4)

### [⬇ Download VibeAmbulance.exe](https://github.com/VRO-platform/VibeAmbulance/releases/latest/download/VibeAmbulance.exe)

One file. No installer, no account, no telemetry.

</div>

Claude Code, Codex, Cursor and other AI agents install packages, start servers and change Windows settings while they work. The job gets done, but the open port, the switched-off protection or the API key in your shell history stays. **VibeAmbulance finds what was left behind, explains why it matters and fixes it once you agree.**

> [!NOTE]
> The app speaks English and Russian. It starts in Russian on a Russian Windows and in English on any other; you can switch in *Settings → Language*. The data on all screenshots is made up.

<img src="docs/images/demo-en.gif" alt="A check after AI agents: scan, findings, a fix and the clean-up page">

## Contents

- [What it checks](#what-it-checks)
- [Getting started](#getting-started)
- [The main page, button by button](#the-main-page-button-by-button)
- [What happens when you press "fix"](#what-happens-when-you-press-fix)
- [Removing the junk](#removing-the-junk)
- [Other tools inside](#other-tools-inside)
- [Safety and privacy](#safety-and-privacy)
- [Checking the download](#checking-the-download)
- [What it cannot do](#what-it-cannot-do)
- [Questions](#questions)
- [Building from source](#building-from-source)

## What it checks

<img src="docs/images/areas-en.png" alt="Five areas: access, protection, rights, keys, forgotten">

| Area | What it looks for | What it can do |
|---|---|---|
| **Access** | Dev servers and databases that other computers can reach (Redis, MongoDB, Docker, Gradio, Node.js debugger and more), tunnels (ngrok, cloudflared, `ssh -R`), wide firewall rules, port forwarding, SSH and WinRM | Close the port, stop the tunnel, disable the rule or the service |
| **Protection** | Microsoft Defender exclusions, UAC, SmartScreen or the firewall switched off, a loose PowerShell script policy, root certificates from mkcert and mitmproxy | Remove the exclusion or certificate, restore the setting |
| **Rights** | Claude Code in `bypassPermissions` mode or with unlimited `Bash`, Codex with `danger-full-access`, auto-approve in VS Code based editors | Return the agent to the mode that asks first |
| **Keys** | API keys in shell history and environment variables, `.env` files committed to Git or missing from `.gitignore`, Git passwords in plain text, tokens in repository addresses | Delete the lines, clean the address, add the file to `.gitignore` |
| **Forgotten** | Dev servers still running, browsers open for remote debugging, scheduled tasks and startup entries that launch scripts | Stop the program, disable the task or startup entry |

Keys are recognised by their shape: Anthropic, OpenAI, OpenRouter, GitHub, GitLab, AWS, Google, Slack, Hugging Face, Stripe, npm, Telegram bots and private key files.

## Getting started

You need 64-bit Windows 10 (build 19041 or later) or Windows 11, and an administrator account.

1. **Download** [VibeAmbulance.exe](https://github.com/VRO-platform/VibeAmbulance/releases/latest/download/VibeAmbulance.exe) and run it. There is nothing to install.
2. **SmartScreen may stop the first start**, because the file has no paid certificate. [Check the file](#checking-the-download) first, then choose *More info → Run anyway*. If you would rather not, [build it yourself](#building-from-source).
3. **Windows asks for administrator rights.** Without them the app cannot read Defender exclusions or change the firewall.
4. On the home page press the blue button **Check after work**. The check only reads and changes nothing.
5. Go through the findings. Fix what you do not need, leave what you put there yourself.

**The best way to use it:** run the check before you let an agent loose, and again when it is done. Everything that appeared in between is marked **New**.

<img src="docs/images/dashboard-en.png" alt="Home page with the check button and free disk space">

## The main page, button by button

<img src="docs/images/tour-en.png" alt="The page with seven numbered marks">

| | On the screen | Meaning |
|---|---|---|
| **1** | Check after work | Runs all five areas |
| **2** | Fix selected | Fixes the ticked findings. Nothing is ticked for you |
| **3** | Remove agent junk | Finds caches and temporary files left by agents |
| **4** | Critical · Warnings · Total | How many findings there are. The line on the left says how many are new since the last check |
| **5** | Access · Protection · Rights · Keys · Forgotten | Click an area to see only its findings |
| **6** | Critical / Warning / Advice, New | How serious it is, and whether it appeared after the last check |
| **7** | Close port | The fix for this finding. The label says exactly what it does |

Each card shows what was found, where, why it matters, and, after **What to do**, a recommendation.

## What happens when you press "fix"

<img src="docs/images/confirm-en.png" width="540" alt="Confirmation window that lists the exact change">

The app shows the exact change and waits. The left button cancels, the red one applies. After a fix it looks at the real state again: *fixed* means the setting has really changed.

| Fix | What changes | How to undo it |
|---|---|---|
| Close a port | A new firewall rule blocks it for other computers. The server keeps working on yours | Unblock it in *Network and ports* |
| Disable a firewall rule | The rule is switched off, not deleted | Enable it in Windows Firewall |
| Disable a service, task or startup entry | It no longer starts by itself | Enable it in *Tasks and services* |
| Remove a Defender exclusion | Defender scans those files again | Add it in Windows Security |
| Remove a development certificate | Windows stops trusting it | Run its tool again, for example `mkcert -install` |
| Change agent settings | One value in the settings file | The old file stays next to it with the `.bak` ending |
| Delete keys from history or a repository address | Only the lines or the login part with the key | Cannot be undone. No copy is made, or the key would live on in the copy |

If a key was exposed, removing it is not enough: replace it on the website of the service. Somebody may have read it already.

<img src="docs/images/keys-en.png" alt="Findings in the keys area">

## Removing the junk

Agents build, download and unpack a lot. The button **Remove agent junk** checks the Temp folder, developer tools and AI assistants.

<img src="docs/images/cleanup-en.png" alt="Clean-up page with sizes and safety marks">

- Caches that are downloaded again when needed are ticked right away: npm, pnpm, uv, pip, Go, NuGet, Cargo, JetBrains, logs of AI assistants.
- Project build folders (`.next`, `build`, `bin`, `obj`) are shown but **not** ticked. You decide.
- Your chats with agents, their settings and your projects are not touched.
- Temporary files younger than 60 minutes are skipped, because a program may still be using them.

The full clean-up page has 37 categories, a search for identical files that never lets you delete the last copy, and a list of the largest files.

## Other tools inside

| Page | What it does |
|---|---|
| **System security** | Checks the registry, network, tasks, services and Windows settings in one go and puts the findings in one list |
| **Tasks and services** | Startup, services, scheduled tasks, running programs with their signatures, a memory check |
| **Registry** | Entries that point to deleted files. A backup is saved before anything is removed, and it can be restored |
| **Network and ports** | Who accepts connections, the firewall, the hosts file, boot protection |
| **Components** | Windows features, Visual C++ libraries, preinstalled apps |
| **System audit** | Security settings, updates and system file integrity, with an HTML report |

## Safety and privacy

- **Nothing changes without your yes.** Every change is listed before it happens.
- **Your data stays on your computer.** There is no telemetry and no update check. The app goes online in two cases, both started by you: to download Microsoft components and to test the connection on the network page.
- **Keys are never shown or saved.** The app reports the place and the kind of a key, not its value, neither on screen nor in the log.
- **Projects are read, not run.** Git repositories are read straight from their files, so settings inside a downloaded project cannot start commands with administrator rights.
- **Links are not followed.** If a folder is a link to another place, only the link can be removed.
- **Windows stays alive.** Services and processes the system needs cannot be stopped.
- **One change at a time.** Long operations can be stopped.

Settings, logs and registry backups live in `%LOCALAPPDATA%\VibeAmbulance`. To remove the app, delete the `.exe` and this folder.

VibeAmbulance helps you notice suspicious things. It does not replace an antivirus.

## Checking the download

Every release is built by [GitHub Actions](.github/workflows/release.yml) from the code in this repository, not on somebody's computer. You can check this in two ways.

Compare the checksum with the `VibeAmbulance.exe.sha256` file in the release:

```powershell
Get-FileHash .\VibeAmbulance.exe
```

Or let [GitHub CLI](https://cli.github.com) confirm where the file was built:

```powershell
gh attestation verify .\VibeAmbulance.exe --repo VRO-platform/VibeAmbulance
```

## What it cannot do

- It sees the state of the computer, not who caused it. A port could have been opened by an agent, an installer or you.
- It does not search your source code for keys, only the places listed above.
- It looks for projects in the root folders of your drives and the usual places in your profile, up to five folders deep. It does not look inside WSL or Docker containers.
- This is the first release. The code is covered by more than 600 automated tests, but in those tests the actions that change Windows itself (firewall, services, certificates) run against stand-ins. Fix findings one at a time and look at the result.

## Questions

<details>
<summary><b>Why does it need administrator rights?</b></summary>

Windows shows Defender exclusions, owners of open ports and other users' tasks only to an administrator. Closing a port or disabling a service also needs these rights.
</details>

<details>
<summary><b>I closed a port. Will my project still work?</b></summary>

Yes, on this computer. Other devices, such as a phone on the same Wi-Fi, will no longer reach it. Remove the block in *Network and ports* when you need them again.
</details>

<details>
<summary><b>It says my agent runs without questions. I did that on purpose.</b></summary>

Then leave it. The app shows the state and the risk, and you decide. A safer habit is to turn full access on for one run, inside a virtual machine.
</details>

<details>
<summary><b>Can I add another language?</b></summary>

The app has English and Russian. English lives in one file, [`en.json`](src/VibeAmbulance/Assets/en.json), next to the Russian originals, so a new language starts with a translated copy of it. Open an [issue](https://github.com/VRO-platform/VibeAmbulance/issues) first.
</details>

## Building from source

You need Windows and the [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0).

```powershell
git clone https://github.com/VRO-platform/VibeAmbulance
```

```powershell
dotnet test VibeAmbulance.sln -c Release
```

A single file that runs without .NET installed:

```powershell
dotnet publish src\VibeAmbulance -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -o publish
```

The app is written in C# and WPF. The only external library is CommunityToolkit.Mvvm.

```text
src/VibeAmbulance/
  Core/                  confirmation window, languages, logs, settings, signature check
  Features/AiAgents/     the check after AI agents
  Features/Cleanup/      junk, identical files, large files
  Features/…             registry, network, tasks, components, audit
  Shell/                 main window and navigation
tests/VibeAmbulance.Tests/
```

## Taking part

Bug reports and ideas are welcome in [issues](https://github.com/VRO-platform/VibeAmbulance/issues). Before sending code, read [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems [privately](SECURITY.md).

[MIT licence](LICENSE) © 2026 V.R.O.

VibeAmbulance is an independent project. It is not affiliated with Anthropic, OpenAI, Microsoft or the makers of other programs named here.
