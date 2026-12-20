---
title: "Backdooring MSI"
date: 2026-11-14 20:00:00 +0530
categories: ["MalDev"]
tags: ["msi", "windows-installer", "initial-access", "red-teaming", "persistence"]
---

![Introduction](/assets/posts/msi_crack.png)

## The Pre-MSI Era of Initial Access

![Introduction](/assets/posts/legacy_flow.png)

Before the widespread weaponization of Microsoft Installer packages, red team engagements and advanced threat actors relied heavily on traditional executable delivery methods to achieve initial access. The standard operational procedure often involved sending phishing emails with `.exe` attachments, hosting malicious binaries on web servers, or using macro-enabled Office documents to drop payloads. While effective, these approaches generated substantial telemetry. 

Antivirus engines flagged suspicious executables based on static signatures, EDR systems logged process creation events for dropped binaries, and users frequently hesitated to run unfamiliar `.exe` files from untrusted sources. When operators sought to avoid direct executable execution, they turned to script-based loaders or DLL side-loading, but these typically required spawning `cmd.exe`, `powershell.exe`, or `regsvr32.exe` as intermediary processes. These high-footprint behaviors made traditional initial access a prime target for defensive controls, forcing attackers into a constant game of cat-and-mouse against increasingly sophisticated detection heuristics.

## The Paradigm Shift Introduced by MSI Backdooring

The strategic adoption of backdoored MSI packages fundamentally altered the initial access landscape by offering attackers a delivery mechanism that is inherently trusted by both users and security infrastructure. Prior to this shift, operators were constrained by the stigma associated with executable attachments and aggressive blocking policies applied to unknown binaries. With MSI backdooring, attackers gained the ability to execute arbitrary code through `msiexec.exe` - a signed Microsoft binary almost universally whitelisted in enterprise environments. 


Unlike standalone executables, MSIs are perceived as legitimate software installers, reducing user suspicion and bypassing application control policies that block unsigned PE files. This paradigm shift moved the focus from delivering a suspicious binary to delivering a seemingly benign installation package that executes malicious logic during its normal operation, drastically reducing the observable attack surface at the point of entry and forcing defenders to look deeper into installer database structures rather than relying solely on binary reputation.

## Understanding MSI Internals and COM Structured Storage

To truly understand how an MSI backdoor operates, one must first understand that an MSI is not a traditional executable but a relational database wrapped in COM Structured Storage. When a developer creates an installer, they are not writing compiled machine code; they are populating database tables that instruct the Windows Installer service what to do. 

An MSI file contains distinct streams analogous to folders and files within a ZIP archive, with the most critical being the Database Stream which houses relational tables governing every aspect of installation. The File Table maps components to source paths and destination directories, telling Windows exactly where to copy each file. The Registry Table defines key-value pairs to create or modify. 

The CustomAction Table defines arbitrary code execution points. And the Binary Table stores executable resources needed during the installation process itself. When `msiexec.exe` processes an MSI, it opens this embedded database and executes SQL-like queries against these tables, meaning two MSIs with identical external appearances can have radically different behaviors based solely on internal table contents, creating perfect camouflage for malicious modifications that preserve file hashes, digital signatures, and visual metadata.

### Key MSI Database Tables

| Table Name | Purpose | Relevance to Backdooring |
| :--- | :--- | :--- |
| File Table | Maps filenames, components, and destination directories | Determines where payload files are written on disk |
| Binary Table | Stores embedded executables, DLLs, and scripts | Holds the actual backdoor binary inside the MSI |
| CustomAction Table | Defines arbitrary code execution points | Specifies when and how the backdoor executes |
| InstallExecuteSequence | Orders all installation actions | Schedules backdoor execution relative to legitimate actions |
| Property Table | Holds runtime variables like INSTALLDIR | Can be manipulated to redirect payload installation paths |

## Windows APIs and the msiexec Execution Context

![Introduction](/assets/posts/msi_flow.png)

Windows APIs are the fundamental building blocks for interacting with the operating system, and understanding how `msiexec.exe` leverages them is critical for both offensive and defensive practitioners. The Windows Installer service interacts with core APIs such as `MsiOpenDatabase` to parse MSI packages, `MsiDoAction` to execute specific installation sequences, and `CreateProcessW` to spawn child processes defined in Custom Actions. 

A backdoored MSI cannot rely on the operator manually executing commands; instead, the malicious logic is encoded directly into the database tables and executed automatically by the Windows Installer engine. When a Custom Action of Type 306 (executable) is triggered, `msiexec.exe` calls `CreateProcessW` with SYSTEM-level privileges if the action is marked as deferred and non-impersonated. This execution context is what makes MSI backdoors so dangerous: the Windows Installer service runs under `NT AUTHORITY\SYSTEM`, meaning any Custom Action scheduled with `Execute="deferred"` and `Impersonate="no"` inherits maximum privileges without triggering UAC prompts, exploit chains, or obvious privilege escalation artifacts in security logs. 

A standard user installing a seemingly harmless utility could inadvertently grant SYSTEM-level access to a malicious payload hidden within the installer, with no indication that elevated privileges were ever requested or granted.

## Getting Hands Dirty: Backdooring Notepad++ with Adaptix C2

For this demonstration, we utilize **Notepad++** as our legitimate base installer and **Adaptix C2** to generate the agent payload injected into the installation process. Before proceeding, configure an Adaptix HTTP Listener with appropriate callbacks and generate an agent payload saved as `nothing.exe`. While OPSEC considerations have been applied to the binary structure—including API hashing, in-memory execution, and entropy reduction—network indicators and C2 configuration in this demonstration are not hardened for production operational use. This implementation serves strictly as educational validation of MSI backdooring mechanics using real-world software and should only be executed in controlled laboratory environments with proper authorization. 

For both methods demonstrated below, we use **InstEd** as our primary MSI editing tool due to its intuitive table-based interface and ability to directly manipulate database records without requiring compilation or external dependencies.

### Method 1: Traditional Backdoor via InstEd Database Modification

The traditional approach involves directly modifying the Notepad++ MSI database using InstEd to embed our Adaptix-generated payload and schedule its execution through a Custom Action within the InstallExecuteSequence. 

Open the original `npp.8.6.4.Installer.x64.msi` in InstEd and navigate to the `Binary` table. Click "Add" to create a new row, assign a memorable name such as `Pain`, and browse to select your `nothing.exe` file generated by Adaptix. 

![Agent into InstEd](/assets/posts/Binartable2.png)

After selecting the file, InstEd will display the binary size in bytes; click OK to confirm. 

![Confirmation](/assets/posts/afterloadingbinary.png)

This step embeds the payload directly into the MSI's Binary stream so it travels with the installer rather than relying on external files that could fail to resolve during deployment.

Next, navigate to the `CustomAction` table and add a new row. Set the `Action` column to a descriptive string like `Run`; this is the identifier you will reference when scheduling the action later. 

Set the `Type` column to `0x00C2` (306 in decimal). This specific type value is critical because it tells the Windows Installer engine to execute an executable file stored in the Binary table: the `0x0002` flag indicates the source is from the Binary table rather than a file path on disk, and the `0x00C0` flags indicate deferred execution with no impersonation, meaning the action runs under the SYSTEM account of the Windows Installer service rather than the installing user. Set the `Source` column to `AgentPayload` (matching the name you assigned in the Binary table), and leave both `Target` and `ExtendedType` columns empty since no command-line arguments or additional parameters are needed.

![CustomAction](/assets/posts/cat.png)

Navigate to the `InstallExecuteSequence` table and add a new row to schedule when this Custom Action executes. Set the `Action` column to `Run` (matching the CustomAction entry you just created). Set the `Condition` column to `NOT REMOVE`. This condition is essential because it ensures the payload only executes during fresh installations or repairs, not during uninstallation. Without this condition, every time a user removes Notepad++, the backdoor would re-execute, potentially triggering detection alerts during routine software maintenance and creating unnecessary forensic artifacts. Set the `Sequence` number to `6500`. This number places the action after `InstallFiles` (typically at sequence 4000) and after most standard installation operations but before finalization actions like `InstallFinalize` (at 6600). 

![InstallExecuteSequence](/assets/posts/IAE1.png)

Choosing 6500 ensures all legitimate files are fully written to disk before the backdoor executes, preventing race conditions where the payload might run before its supporting environment is ready. 

Save the modified MSI as `backdoor.msi` to preserve the original file.

![Backdoored MSI](/assets/posts/finalmsi.png)

Double-click `backdoor.msi` to install it normally.

![MSI Execution](/assets/posts/backdoormsiexecution.png)

Once installation completes, check your Adaptix C2 console—you will see a successful callback confirming the payload executed with SYSTEM privileges. 

![C2 Callback](/assets/posts/Callback.png)

Meanwhile, Notepad++ opens and functions completely normally, providing no visual indication to the user that anything malicious occurred.

![Notepad++](/assets/posts/notepad++.png)

### Method 2: Transform-Based Backdoor

Transform-based backdooring offers superior operational security because it leaves the original Notepad++ MSI completely unmodified, preserving Don Ho's digital signature, certificate chain, and file hash. 

Open the legitimate `npp.8.6.4.Installer.x64.msi` in InstEd and immediately select `Transform → New Transform` from the top menu. 
![New Transform](/assets/posts/New-Transform.png)

Creating this dummy transform first is a critical prerequisite: InstEd requires an active transform context before it can track any modifications as differential changes rather than direct edits to the base MSI. Without initializing a transform session, any changes you make would permanently alter the original MSI file, defeating the entire purpose of using transforms for stealth. The dummy transform establishes the tracking layer that allows InstEd to record your additions as delta records instead of overwriting the vendor's database.

With the transform context active, repeat the exact same steps from Method 1: load `nothing.exe` into the `Binary` table with a memorable name like `Pain`, add a `CustomAction` row with `Type` set to `0x00C2` referencing that binary name, and schedule it in the `InstallExecuteSequence` at sequence `6500` with the `NOT REMOVE` condition. 

As you make each modification, InstEd highlights the changed rows in green, visually distinguishing your additions from the original vendor data. This color-coding provides immediate confirmation that your changes are being tracked as transform deltas rather than permanent edits. 

![Changes](/assets/posts/MST-Changes.png)

After completing all modifications, select `Transform → Generate Against`

![Generate Transform](/assets/posts/Generate-Transform.png)

choose the original Notepad++ MSI as the reference file, and save the output as `pure.mst`. 
![Transformed MST](/assets/posts/pure.png)

This generates a standalone transform file containing only the database records you added, leaving the original MSI byte-for-byte identical to the vendor's release.

Execute the backdoored installation using the following command:

```bash
msiexec /i npp.8.6.4.Installer.x64.msi TRANSFORMS=pure.mst /qn
```

![Transforms](/assets/posts/transform-execution.png)

This command instructs Windows Installer to open the legitimate Notepad++ MSI (`/i` flag), apply the malicious transform in-memory before beginning the Execute Sequence (`TRANSFORMS=pure.mst`), and run silently without any UI (`/qn` flag). The `/qn` flag is particularly important here because it suppresses all installation dialogs, progress bars, and completion notifications, ensuring the user sees absolutely nothing while the backdoor executes.
Without the `TRANSFORMS=` parameter, Windows Installer ignores the MST file entirely and installs the legitimate package without any malicious modifications. 

After execution, check your Adaptix C2 console for the expected callback.

![C2 Callback](/assets/posts/Callback.png)

The fundamental difference between the two methods lies in what gets modified and how detection surfaces respond. In Method 1, the MSI file itself is permanently altered: its digital signature is broken, its hash changes, and static analysis tools immediately flag it as tampered. The backdoor is self-contained within a single file that executes automatically when double-clicked, making it convenient but forensically obvious. In Method 2, the original MSI remains cryptographically pristine: signatures validate, hashes match vendor baselines, and pre-installation inspection reveals zero anomalies. The malicious logic exists only in the separate `.mst` file and is applied transiently in memory during installation. 

However, this comes with an operational trade-off: the transform cannot execute independently and requires either command-line invocation, deployment system integration, or pipeline compromise to deliver the `TRANSFORMS=` argument. Method 1 sacrifices stealth for simplicity; Method 2 sacrifices convenience for near-perfect static evasion.

## Situational Awareness: How the Binary Table Writes Files

![Introduction](/assets/posts/msi_tables.png)

Understanding how the Binary Table interacts with the File Table is essential for predicting where backdoor payloads will land on disk. When the Windows Installer engine processes the `InstallFiles` standard action, it performs a multi-step resolution process: it queries the File Table to identify all files belonging to components marked for installation, reads the `FileName` column to determine the destination filename, resolves the parent component's directory via the Component Table, reads the `Directory_` column to determine the absolute installation path, and if the file's source is referenced in the Binary Table, extracts the binary stream data and writes it to the resolved destination path. This means the exact location where a backdoor binary lands is deterministically predictable by inspecting the File Table and Component Table. If the File Table specifies `Name="npp_update_helper.exe"` and the Component Table resolves to `[ProgramFiles64Folder]Notepad++\`, the payload will be written to `C:\Program Files\Notepad++\npp_update_helper.exe`. Defenders can use this deterministic mapping to build allowlists of expected file paths for legitimate installers and flag any deviations as suspicious.

## Defensive Perspectives: Detection and Evasion Mechanics

From a defensive and educational perspective, understanding how MSI backdoors are detected is crucial for building robust security controls. While MSIs avoid the stigma of executable attachments, they are not entirely invisible. Modern EDRs and SIEM platforms may detect backdoored installers through multiple layers of telemetry and behavioral analysis. Defenders should implement the following detection strategies across the kill chain:

-   **Pre-installation database inspection:** Use tools like Orca, LessMSI, or PowerShell's `WindowsInstaller.Installer` COM object to enumerate CustomAction, InstallExecuteSequence, Binary, and File tables before execution. Flag MSIs containing unknown executables, DLL exports matching known C2 frameworks, or sequence scheduling anomalies deviating from vendor baselines.
-   **Command-line argument monitoring:** Alert on `msiexec.exe` processes launched with `/quiet`, `/qn`, or `/passive` flags combined with `TRANSFORMS=` parameters pointing to non-standard or user-writable paths. Legitimate enterprise deployments rarely apply transforms silently from untrusted locations.
-   **Child process telemetry:** Monitor for `msiexec.exe` spawning child processes with command-line arguments inconsistent with legitimate installation behavior. Executable-based Custom Actions generate distinctive process creation events that correlate with installation timestamps.
-   **Memory permission transitions:** Track anomalous memory allocation patterns within `msiexec.exe`, particularly Read-Write to Read-Execute permission changes on newly allocated regions. Script-based Custom Actions loading into the Windows Script Host subsystem generate identifiable engine initialization events.
-   **Module loading anomalies:** Detect unexpected DLL loads within the `msiexec.exe` process space, especially those with export names matching offensive tooling or lacking valid digital signatures. Compare loaded modules against a baseline of known-good installer dependencies.
-   **Post-installation artifact correlation:** Examine newly created services, registry run keys, scheduled tasks, or network connections established during the Execute Sequence. Correlate these artifacts with Windows Event Log MSI installation events (IDs 11707, 11708, 11724, 11907) to reconstruct installation timelines and identify deviations from approved software deployment patterns.
-   **Application Control enforcement:** Implement policies restricting `msiexec.exe` to execute only signed MSIs from approved publishers, while logging and blocking unsigned or unexpectedly modified packages. Create preventive controls that complement detective measures and reduce the attack surface available for MSI-based initial access.
