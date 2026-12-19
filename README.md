# Advanced Cyber Forensics Practical

**Submitted by:** Nand Gajera  
**Enrollment number:** 25003111008081023  
**Program:** Master of Technology in Cyber Security  
**School:** School of Information Technology, Artificial Intelligence and Cyber Security (SITAICS)  
**University:** Rashtriya Raksha University, Gandhinagar

## Contents

- [Sample 1: Stuxnet (`stx.zip`)](#sample-1-stuxnet-stxzip)
- [Sample 2: Prolaco (`Prolaco.7z`)](#sample-2-prolaco-prolaco7z)
- [Sample 3: Zegost (`zegost.7z`)](#sample-3-zegost-zegost7z)
- [Sample 4: Taidoor](#sample-4-taidoor)
- [Sample 5: Mader (`mader.7z`)](#sample-5-mader-mader7z)
- [Sample 6: WannaCry (`wanncry.7z`)](#sample-6-wannacry-wanncry7z)

> **Scope note:** This report records findings and indicators transcribed from the supplied practical. VirusTotal detection counts are those shown at the time of the original analysis and may have changed. Memory images and extracted binaries are not included here.

## Sample 1: Stuxnet (`stx.zip`)

**Memory image:** `stuxnet.vmem`  
**Volatility profile:** `WinXPSP2x86`

### 1. Identify the suspicious process or processes

```bash
vol2 -f stuxnet.vmem imageinfo
vol2 -f stuxnet.vmem --profile=WinXPSP2x86 psscan
```

Two suspicious `lsass.exe` processes were found: **PID 1928** and **PID 868**. Both were created at `2011-06-03 04:26:55 UTC`. The apparently legitimate `lsass.exe` was **PID 680**, created during system startup on `2010-10-29`.

### 2. Dump the suspicious processes and assess them

```bash
vol2 -f stuxnet.vmem --profile=WinXPSP2x86 procdump -p 1928 --dump-dir=./
vol2 -f stuxnet.vmem --profile=WinXPSP2x86 procdump -p 868 --dump-dir=./
sha256sum executable.1928.exe
sha256sum executable.868.exe
```

The dumped executables were approximately 9 KB. The report records VirusTotal detections of **53/68** for PID 1928 and **57/71** for PID 868, with Stuxnet/Duqu-related labels. Code insights for PID 1928 described privilege enablement, obfuscated strings, dynamic API resolution, a manual PE loader, and in-memory API modification. These findings support the conclusion that **both processes were malicious**.

### 3. Identify the parent processes

```bash
vol2 -f stuxnet.vmem --profile=WinXPSP2x86 psscan
```

Both suspicious processes have **PPID 668 (`services.exe`)**. The genuine `lsass.exe` (PID 680) is a child of **`winlogon.exe` (PID 624)**. The extra `lsass.exe` instances, their late creation time, and their parent process are anomalous.

### 4. Identify privileges assigned to the suspicious processes

```bash
vol2 -f stuxnet.vmem --profile=WinXPSP2x86 privs -p 1928
vol2 -f stuxnet.vmem --profile=WinXPSP2x86 privs -p 868
```

The report identifies these high-risk privileges as present and enabled on the suspicious processes:

- **SeDebugPrivilege** — permits debugging other processes and can facilitate access to their memory.
- **SeTcbPrivilege** — grants the ability to act as part of the operating system.
- **SeLoadDriverPrivilege** — permits loading and unloading device drivers.
- **SeImpersonatePrivilege** — permits impersonating a client after authentication.
- **SeCreateTokenPrivilege** — present on PID 868; permits creation of access tokens.

This privilege set is consistent with the ability to manipulate processes and load kernel components. Possession of a privilege does not by itself prove how it was used; the other memory and persistence evidence is considered together.

### 5. Determine whether persistence was used

```bash
vol2 -f stuxnet.vmem --profile=WinXPSP2x86 callbacks
vol2 -f stuxnet.vmem --profile=WinXPSP2x86 modules | egrep -i "mrxnet|mrxcls"
vol2 -f stuxnet.vmem --profile=WinXPSP2x86 moddump -b 0xf895a000 -D ./
vol2 -f stuxnet.vmem --profile=WinXPSP2x86 moddump -b 0xb21d8000 -D ./
```

The callbacks and module listings led to two suspicious kernel drivers: `mrxcls.sys` and `mrxnet.sys`. Registry analysis reported these service entries:

| Service key | Image path |
|---|---|
| `HKLM\SYSTEM\ControlSet001\Services\MRxCls` | `\??\C:\WINDOWS\system32\Drivers\mrxcls.sys` |
| `HKLM\SYSTEM\ControlSet001\Services\MRxNet` | `\??\C:\WINDOWS\system32\Drivers\mrxnet.sys` |

The driver `driver.b21d8000.sys` had SHA-256 `6aa1f54fbd8c79a3109bfc3e7274f212e5bf9c92f740d5a194167ea940c3d06c` and was reported as malicious by 50/71 vendors. The service registrations indicate driver-based persistence.

**Conclusion:** Stuxnet was observed running as two anomalous `lsass.exe` processes (PIDs 868 and 1928), with high-risk privileges, and using the `mrxcls.sys` and `mrxnet.sys` drivers for kernel-level persistence.

## Sample 2: Prolaco (`Prolaco.7z`)

**Scenario:** Host `192.168.1.100` was suspected of sending spam.  
**Memory image:** `prolaco.vmem`  
**Volatility profile:** `WinXPSP2x86`

### 1. Identify the host sending spam

```bash
vol2 -f prolaco.vmem imageinfo
vol2 -f prolaco.vmem --profile=WinXPSP2x86 connscan
```

Two connections were recorded from `192.168.1.100` (local ports 1036 and 1037) to `192.168.1.3:25` (SMTP). Both were associated with **PID 1700**, consistent with repeated SMTP activity from the host.

### 2. Identify the process responsible

```bash
vol2 -f prolaco.vmem --profile=WinXPSP2x86 psscan
```

PID 1700 was identified as **`nvid.exe`**, a name resembling NVIDIA software. Its ownership of the SMTP connections and the executable's reported malware classification identify it as the suspected spambot.

### 3. Dump the process and assess it

```bash
vol2 -f prolaco.vmem --profile=WinXPSP2x86 psscan
vol2 -f prolaco.vmem --profile=WinXPSP2x86 procdump --offset=0x00000000016ba360 -D ./
sha256sum executable.1700.exe
```

The dumped executable's SHA-256 was:

```text
cab293d34cbb2b03284b2bd845e02f0ff726efa8a0b73fb53ed917ee2321fb85
```

The report records **57/69** VirusTotal detections and labels associated with Prolaco and spam activity. Additional indicators are process name `nvid.exe` and SMTP traffic to `192.168.1.3:25`.

### 4. Identify another related process

`rundll45.exe` (**PID 1072**) had **PPID 1700**, making it a child of `nvid.exe`. It was created at `2014-10-17 09:16:18 UTC` and exited one second later. The name resembles the legitimate `rundll32.exe`.

**Conclusion:** PID 1700 (`nvid.exe`) was associated with direct SMTP connections and a Prolaco-classified executable. A short-lived child process, `rundll45.exe`, was also observed.

## Sample 3: Zegost (`zegost.7z`)

**Scenario:** A callback from `192.168.1.60` to `xntk0520.9966.org` on port 8000 was reported; the domain resolved to `192.168.1.22`.  
**Memory image:** `zegost.vmem`  
**Volatility profile:** `Win7SP1x86`

### 1. Identify the process connecting to the C2

```bash
vol2 -f zegost.vmem imageinfo
vol2 -f zegost.vmem --profile=Win7SP1x86 netscan
```

The connection `192.168.1.60:49157 -> 192.168.1.22:8000` was associated with **`svchost.exe`, PID 880**. The reported connection state was `CLOSED`.

### 2. Identify the process path

```bash
vol2 -f zegost.vmem --profile=Win7SP1x86 cmdline -p 880
```

The command line was:

```text
C:\Windows\system32\svchost.exe -k netsvcs
```

### 3. Assess whether the process is legitimate

```bash
vol2 -f zegost.vmem --profile=Win7SP1x86 dlllist -p 880
```

The executable path and `-k netsvcs` argument are consistent with a service-host process. However, the module list included an anomalous file at base address `0x10000000`:

```text
c:\users\test\application data\acd systems\acdsee\imageik.ddf
```

The file was loaded from a user-profile directory and had an unusual `.ddf` extension.

### 4. Dump and identify the suspicious module

```bash
vol2 -f zegost.vmem --profile=Win7SP1x86 dlldump -p 880 -b 0x10000000 -D ./
sha256sum module.880.ea13030.10000000.dll
```

The module was dumped as `module.880.ea13030.10000000.dll`. Its SHA-256 was:

```text
c18f5d1249171ff701da3c6b0159b365c11bdc26af506afd422ba0e1f4bd566b
```

The report records **57/72** VirusTotal detections and Zegost/Redosdru-related labels. This supports the finding that the process hosted a malicious module.

### 5. Establish the module's relationship to the C2 domain

```bash
strings module.880.ea13030.10000000.dll | grep -i "xntk0520.9966.org"
```

The domain `xntk0520.9966.org` was found in the dumped module, linking the suspicious DLL to the reported callback.

**Conclusion:** A suspicious Zegost-family DLL (`imageik.ddf`) was loaded into the otherwise normally named `svchost.exe` process (PID 880). The DLL contained the reported C2 domain.

## Sample 4: Taidoor

**Scenario:** A callback from `192.168.1.60` to `200.2.126.61` on port 443 was reported.  
**Memory image:** `taidoor.vmem`  
**Volatility profile:** `Win7SP1x86`

### 1. Identify the process connecting to the C2

```bash
vol2 -f taidoor.vmem --profile=Win7SP1x86 netscan
```

The connection `192.168.1.60:49161 -> 200.2.126.61:443` was associated with **`svchost.exe`, PID 1412**. The reported state was `CLOSED`.

### 2. Identify the process path

```bash
vol2 -f taidoor.vmem --profile=Win7SP1x86 cmdline -p 1412
vol2 -f taidoor.vmem --profile=Win7SP1x86 dlllist -p 1412
```

The image path was `C:\Windows\system32\svchost.exe`, but the command line was only `svchost.exe`, without a service-group argument such as `-k netsvcs`.

### 3. Assess the process

The process name and path alone appeared legitimate, but the running instance was anomalous:

- It was created at `2017-03-04 14:38:48 UTC`, later than the other observed `svchost.exe` processes.
- Its parent was reported as unavailable; PPID was 2504.
- It lacked the usual `-k <group>` argument.
- Memory analysis showed a private executable, read/write region containing an `MZ` header.
- The dumped executable had SHA-256 `e5d60ec098adb0d867216d80d6cef9d6398d13c162efa9904590ee6215b2e85d`; the report records **57/69** VirusTotal detections.

### 4. Identify what differs from a normal process

`ldrmodules` reported the file-mapped `svchost.exe` image at `0x00f30000` as absent from the `InLoad`, `InInit`, and `InMem` lists. The PEB instead reported an image base of `0x00400000`, where a private `PAGE_EXECUTE_READWRITE` region contained an `MZ` header. The original image mapping and the PEB image base therefore did not agree.

### 5. Identify the injection technique

```bash
vol2 -f taidoor.vmem --profile=Win7SP1x86 ldrmodules -p 1412
vol2 -f taidoor.vmem --profile=Win7SP1x86 hollowfind -p 1412
```

The reported base-address and memory-protection discrepancy is consistent with **process hollowing**. The evidence identifies a suspicious PE at `0x00400000` and a separate mapping for the original `svchost.exe`; it does not support describing the payload as occupying the same address as the original image.

**Conclusion:** PID 1412 was a hijacked `svchost.exe` instance exhibiting process-hollowing indicators and a connection to `200.2.126.61:443`.

## Sample 5: Mader (`mader.7z`)

**Memory image:** `mader.vmem`  
**Volatility profile:** `WinXPSP2x86`

### 1. Identify SSDT hooks and hooked functions

```bash
vol2 -f mader.vmem --profile=WinXPSP2x86 ssdt | egrep -v '(ntos|win32k)'
```

The following SSDT entries were reported as owned by `core.sys`:

| Function | Entry |
|---|---:|
| `NtClose` | `0x0019` |
| `NtCreateKey` | `0x0029` |
| `NtDeleteKey` | `0x003f` |
| `NtDeleteValueKey` | `0x0041` |
| `NtLoadKey` | `0x0062` |
| `NtOpenKey` | `0x0077` |
| `NtReplaceKey` | `0x00c1` |
| `NtRestoreKey` | `0x00cc` |
| `NtSetValueKey` | `0x00f7` |

Most of the listed hooks concern registry operations; `NtClose` concerns handle closing.

### 2. Identify the driver implementing the hooks

```bash
vol2 -f mader.vmem --profile=WinXPSP2x86 modules
vol2 -f mader.vmem --profile=WinXPSP2x86 moddump -b 0xf61cb000 -D ./
sha256sum driver.f61cb000.sys
```

The hooks were attributed to `core.sys`, loaded from `\SystemRoot\system32\drivers\core.sys` at base address `0xf61cb000`. The dumped driver's SHA-256 was:

```text
19c2d7beb83eebe6b3f0602013def4aca632ddbde73d2e951726edae2288214e
```

### 3. Determine what activity the rootkit monitors

```bash
vol2 -f mader.vmem --profile=WinXPSP2x86 callbacks
vol2 -f mader.vmem --profile=WinXPSP2x86 driverirp
```

The report attributes these monitoring mechanisms to `core.sys`:

- `PsSetCreateProcessNotifyRoutine` — process-creation notifications.
- SSDT hooks on registry and handle-related functions.
- IRP handlers for `IRP_MJ_CREATE`, `IRP_MJ_CLOSE`, and `IRP_MJ_DEVICE_CONTROL`.
- A `GenericKernelCallback` reported at the same address as the process-notify routine.

Together, these findings indicate monitoring of process creation, registry activity, and file/device interactions.

### 4. Dump and assess the driver

```bash
vol2 -f mader.vmem --profile=WinXPSP2x86 moddump -r core.sys -D ./
```

The dumped driver was reported as malicious by **51/71** VirusTotal vendors, with rootkit/Mader-related labels. Its SSDT hooks and callbacks are consistent with a kernel rootkit.

**Conclusion:** `core.sys` implements the observed Mader rootkit hooks and monitors registry, process, and device/file activity.

## Sample 6: WannaCry (`wanncry.7z`)

**Memory image:** `wanncry.vmem`  
**Volatility profile:** `Win7SP1x64`

### 1. Identify malicious and suspicious processes

```bash
vol2 -f wanncry.vmem imageinfo
vol2 -f wanncry.vmem --profile=Win7SP1x64 pstree
```

The process tree showed the following reported components:

- **`WannaCry.EXE` (PID 2464):** main ransomware process, spawned by `explorer.exe` (PID 1340).
- **`@WanaDecryptor` (PIDs 2340 and 2752):** associated with the ransom note and spawned by PID 2464.
- **`taskdl.exe` (PID 2084):** reported as a secondary WannaCry component.
- **`taskhsvc.exe` (PID 2092):** spawned by PID 2340 and considered suspicious because it imitates a Windows service name.

### 2. Identify suspicious files opened by the malware

```bash
vol2 -f wanncry.vmem --profile=Win7SP1x64 handles -p 2464,2340,2752 -t File
```

The report highlights two files opened by PID 2464:

| File | Path | Significance reported |
|---|---|---|
| `00000000.eky` | `\Device\HarddiskVolume1\Users\labib\Desktop\00000000.eky` | WannaCry-related key artifact. |
| `hibsys.WNCRYT` | `\Device\HarddiskVolume1\Users\labib\AppData\Local\Temp\hibsys.WNCRYT` | Temporary file associated with the encryption activity. |

### 3. Identify mutexes

```bash
vol2 -f wanncry.vmem --profile=Win7SP1x64 handles -p 2464,2340,2752 -t Mutant
```

PID 2464 held:

- `MsWinZonesCacheCounterMutexA` (handle `0x84`)
- `MsWinZonesCacheCounterMutexA0` (handle `0x8c`)

The report identifies these names as WannaCry infection markers. The other two decryptor processes showed unnamed mutants.

### 4. Review DLLs loaded by the malicious processes

```bash
vol2 -f wanncry.vmem --profile=Win7SP1x64 dlllist -p 2464,2340,2752
```

The observed modules were primarily legitimate Windows DLLs loaded from `System32` or `SysWOW64`. The report notes cryptography-related modules such as `CRYPT32.dll`, `CRYPTBASE.dll`, and `MSASN1.dll`, and networking modules such as `WININET.dll`, `urlmon.dll`, `WS2_32.dll`, and `MSWSOCK.dll`. The malicious behavior was attributed to the WannaCry executables rather than a clearly identified rogue DLL.

### 5. Determine whether a DLL was injected

```bash
vol2 -f wanncry.vmem --profile=Win7SP1x64 malfind -p 2464,2340,2752
vol2 -f wanncry.vmem --profile=Win7SP1x64 ldrmodules -p 2464,2340,2752
```

The supplied `dlllist` results did not show an injected DLL. This alone is not conclusive; `malfind` and `ldrmodules` are the suggested complementary checks. The report characterizes WannaCry as running primarily as standalone processes rather than relying on DLL injection.

### 6. Identify persistence

```bash
vol2 -f wanncry.vmem --profile=Win7SP1x64 printkey -K "software\Microsoft\Windows\CurrentVersion\Run"
```

The user's `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` key reportedly contained:

```text
gvwcegcjpglxe848 = "C:\Users\labib\Desktop\tasksche.exe"
```

The random-looking value name and `tasksche.exe` path were identified as WannaCry persistence. A separate `Sidebar` autorun entry in the NetworkService hive was reported as a normal Windows entry.

### 7. Identify Bitcoin addresses

The report identifies these three WannaCry ransom-wallet addresses:

```text
115p7UMMngoj1pMvkpHijcRdfJNXj6LrLn
12t9YDPgwueZ9NyMgw519p7AA8isjr6SMw
13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94
```

The source notes that a broad string-matching expression also returned false positives; the addresses above were the valid addresses identified in the analysis.

### 8. Identify `.onion` domains

```bash
strings -a -n 8 wanncry.vmem | grep -Eoi '[a-z2-7]{16,56}\.onion' | sort -u
```

The following five domains were recovered:

```text
57g7spgrzlojinas.onion
76jdd2ir2embyv47.onion
cwwnhwhlz52maqm7.onion
gx7ekbenv2riucmf.onion
xxlvbrloxvriy2c5.onion
```

The report associates these Tor hidden-service addresses with WannaCry and identifies `taskhsvc.exe` (PID 2092) as a suspicious Tor-related component.

**Conclusion:** The memory image contained WannaCry-related processes, file and mutex artifacts, a Run-key persistence entry, three reported ransom-wallet addresses, and five `.onion` domains.
