# Content Guard

Blocks adult websites on a Windows PC. One small file, nothing else to install.

Works on Windows 11, and on Windows 10 from the May 2019 update (version 1903) onwards. Not for Windows 7 or 8.

## Install

**[Download ContentGuardSetup.exe](download/ContentGuardSetup.exe)**, then:

1. Open `ContentGuardSetup.exe` and click **Yes** when Windows asks.
2. Choose a password, tick the agreement box, and click **Install**.
3. Close and reopen any browser windows.

It starts by itself with Windows. The app window shows whether blocking is really working, by testing it.

The file is not signed with a paid certificate, so Windows may say "Windows protected your PC". Choose
**More info**, then **Run anyway**. PCs with Smart App Control turned on may refuse to run it.

## Use

The app window shows only whether blocking is on. Changing anything needs the password, under **Manage**:

- **Also block:** add any site.
- **Always allow:** for a site blocked by mistake.
- **Change password.**

To remove the app, use Windows Settings > Apps > Installed apps. That needs the password too, and puts your previous
settings back.

It is meant for people who know about it and have agreed to it. A trusted person can choose and keep the password.

## How it blocks

| Layer | What it does |
|---|---|
| Online filter | Windows looks up every website name through [Cloudflare for Families](https://one.one.one.one/family/), which refuses adult sites. |
| Site list | A built-in list, plus your own, in the Windows hosts file. Works even if the online filter cannot be reached. |
| Browser settings | Chrome, Edge, Brave and Firefox use the filter instead of their own lookups. Google safe search is locked on in Chrome, Edge and Brave, and Bing's in Edge. The other browsers have Bing image and video search blocked. |

A background service checks every 30 seconds and repairs anything that was changed.

**Privacy:** website names are sent to Cloudflare to be checked. Content Guard keeps no history.

## What it does not do

- It does not stop VPNs or the Tor browser.
- Reddit and X are left open on purpose, so adult posts there are still reachable. The password holder can block them.
- New adult sites can get through until Cloudflare lists them.
- Someone with administrator rights on the PC can always force it off.
- If a network blocks the online filter, only the site list applies until you leave that network. The app says so.

## Forgotten password

There is no reset. An administrator can delete `C:\ProgramData\ContentGuard`, then run
`"C:\Program Files\Content Guard\ContentGuard.exe" --uninstall`, which will accept any password.

## Build and test

Needs the .NET 10 SDK, only for developers.

```
dotnet test tests
dotnet build src -c Release -o out
```

To release a new version, copy `out/ContentGuard.exe` to `download/ContentGuardSetup.exe`. The setup file and the app are the same program.
`tests/end-to-end.ps1` installs, checks and removes it on a real Windows machine; GitHub runs it on every push.
