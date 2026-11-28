# Windows build checks

Run `build.bat` from a normal Windows shell. It installs pinned dependencies from
`requirements-build.txt` and uses the standard PyInstaller bootloader.

The build downloads the Windows amd64 releases of [tun2socks 2.5.2](https://github.com/xjasonlyu/tun2socks/releases/tag/v2.5.2), [Wintun 0.14.1](https://www.wintun.net/) and sing-box. It verifies the downloads before packaging them into a single executable. Import a connection string containing the server CA when connecting to a server with a private CA.

Some workspaces have an inheritable Low mandatory integrity label. Windows starts
executables carrying that label at Low integrity, preventing writes to the
ordinary Medium-integrity TEMP despite the user's NTFS access rights.
`build.bat` sets the build-only venv launchers to Medium. `client.spec` removes
the release exe's inherited label so a regular launch runs at Medium and a
launch elevated through UAC can run at High. Setting the release exe explicitly
to Medium restricts even an elevated launch and causes Wintun error `0x522`.

`diagnose_temp.c` reproduced the startup failure. The same exe failed with Windows
error 5 at Low integrity (0x1000), then created, wrote and removed temporary
files at Medium integrity (0x2000), including through the original PyInstaller
algorithm.

Build preflight requires the audio dependencies, collects the SoundCard WASAPI
header, NumPy FFT and CFFI, and checks that PortAudio's Windows DLL is present.

To test the actual compiled audio path without connecting the tunnel:

```powershell
dist\SmtpTunnelClient.exe --diagnose-audio build\audio-frozen.json --test-tone
```

This opens the real loopback recorder, briefly plays a 1 kHz tone through the
default speaker, checks captured samples and the FFT, and writes numeric
diagnostics only (no audio recording). Omit `--test-tone` for a silent device
check. Normal startup is unchanged.

## Split tunelling engine

`build.bat` fetches the Windows amd64 engine with `packaging/fetch_sing_box.py`.
The script verifies SHA-256 on the pinned release ZIP before extracting it
into `build/`. PyInstaller embeds the engine in the client exe and extracts
it at launch. The [sing-box 1.14.4 source](https://github.com/SagerNet/sing-box/tree/v1.14.4)
and [license](https://github.com/SagerNet/sing-box/blob/v1.14.4/LICENSE) cover
the bundled engine.

In split mode, DNS uses Google Public DNS over HTTPS. Domain rules choose the DNS exit for
matching queries. Other queries use the default route. Program rules apply
to the ensuing connections. The engine routes TCP and UDP, and the split mode
rejects ICMP echo because the SMTP SOCKS transport cannot carry it.

Run `python -m unittest discover -s tests` for rule validation and ordering
checks. To build a preview outside the working `dist/`, use
`python -m PyInstaller --noconfirm --distpath build/split-preview --workpath build/split-preview-work client.spec`.
