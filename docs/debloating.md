# Debloating in Privacy

**Compatibility is still being tested.** The Windows and macOS adapters have been exercised on disposable files and simulated players. Live removal and recovery on BlueStacks 5 and Apple Silicon BlueStacks Air still need verification. Keep an independent backup of any instance you care about.

## Review a cleanup

1. Open **Privacy**. Tick one or more instances in **Debloating**. The radio buttons for the in-guest tracker block are independent.
2. Choose a profile and select **Preview cleanup**. Preview reads the current configuration, player, Android package records and selected paths. You can close the review without applying anything.
3. If Android is unavailable, review **Prepare and preview** first. This can start a player, connect its bundled ADB and temporarily change supported settings. Select every affected instance before a shared change. The app never checks another instance for you.
4. Check the final list for each instance, including skipped packages, file paths, shutdown, permissions and any Home change. Approve only the actions you want. A change in ownership, scope or files can invalidate the review.
5. Read the results. **Retry failed** selects only instances that still need attention and opens a fresh review. If a change requires additional instances, you must select them explicitly.

A failure blocks dependent changes. Independent, verified instances can continue. A same-storage backup lets the tool reverse changes, but it cannot recover a deleted instance or a lost drive.

![Example review with one ready player, its APK and folder changes, and a second player blocked by an unverified ADB listener](screenshots/privacy-review.png)

## Choose what to remove

| Profile | Candidates |
| --- | --- |
| Essential Debloat | Advertising and promotional apps, plus the five promotional folders |
| Extended Debloat | Essential and all other verified optional catalog apps, including Home, accounts and billing when safe |
| Advanced | Individual package, file type, folder and permission choices for this session |
| Custom | Named choices saved on this computer, with JSON import and export through **Profiles** |

Both presets select APK files and compiled code. **Application data** and **Restrict future writes** are off by default. App data may include sign-in state, downloaded assets or local game progress. Leave it unchecked if you need to keep them.

![Profile editor showing separate package policies, file choices and promotional folders](screenshots/privacy-profile.png)

**Customize** opens the editor. **Use checkbox** follows the package checkbox. **Protect** adds it to the allowlist, **Clean** requests it through the blocklist and **Exclude** leaves it alone. Protection and exclusion take precedence. No profile can override the catalog or device checks. Use **Save profile** to keep a name or update an existing profile after confirmation. Imported profiles contain choices only. They cannot supply commands, instance IDs, paths, download locations or signing trust.

The folder choices are `topbar`, `Promotions`, `Onboardings`, `nowBux` and `Flyers` inside the selected instance. Clear every package operation for a folder-only cleanup. This needs no Android access. If the player is running, confirm any quit prompt in BlueStacks. Its folders stay untouched until shutdown is verified. A folder with links, unsupported permissions, more than 100,000 entries or over 512 MiB of files can block cleanup. Exclude the affected folder to proceed with other choices.

### Why a package can be skipped

The 13 catalog entries are candidates. Each instance gets its own checks. For example, a billing service on one player may be required by another application, while the same package may be absent on a second player. A name match alone is insufficient.

- Android user 0 must be the only user and the current user. The package identity, version, app UID, installation paths and requested files must agree. System apps and packages with a shared UID are protected.
- Unavailable role or service information, an active dependency or an uncertain app data owner can prevent removal. For account, billing and ad services, the app also checks Android's package visibility report for possible dependencies, including those of inactive apps. Missing or ambiguous evidence keeps the service protected.
- Older Android builds may lack [role information](https://developer.android.com/reference/android/app/role/RoleManager) or the [package visibility data](https://developer.android.com/training/package-visibility/declaring) used for these checks. The review explains skipped items. Folder-only cleanup remains available without these Android features.
- **APK files**, **Compiled code** and **Application data** are independent. APK removal can leave a Package Manager entry. Android may rebuild compiled code or recreate app data when an app runs again.

Save your work first. Android force-stops each eligible app before its files move, even if you selected only compiled code or data. Unsaved changes can be lost. Reopen an app you kept or restored if its notifications or other background activity stop.

## Home apps

If a selected package supplies Home, the tool checks Android's enabled Home apps and current default. It reuses a suitable installed Home. If several alternatives are available, choose the one you want in Android Home settings.

**Get KISS** saves the pinned [F-Droid release of KISS Launcher](https://f-droid.org/packages/fr.neamar.kiss/) to a new file for review. Only this release is eligible for automatic download. The first installation requires a reviewed APK. Automatic installation becomes eligible only after the same verified KISS build has opened as the default Home on a matching BlueStacks release, Android API and CPU architecture in this app session.

**Local APK** lets you choose another launcher. Files other than the pinned release require [Android SDK Build Tools](https://developer.android.com/tools/releases/build-tools) and Java for manifest and [signature verification](https://developer.android.com/tools/apksigner). Check the displayed package, signer and file digest before trusting that file. A valid signature does not establish a publisher's reputation. The tool refuses to replace an installed app.

When Android opens Home settings, choose the replacement. The original launcher stays in place until Android reports the new default and the app opens in the foreground. If you decline or verification fails, review the recovery result. Approval never transfers to a different APK.

## Platform behavior

| Capability | Windows | macOS |
| --- | --- | --- |
| Installation | Supported registry editions with an identified Engine directory and player | BlueStacks Air bundle and shared configuration on Apple Silicon |
| Android access | Bundled ADB and verified player port. Classic builds may temporarily enable Native Root. Patch-mode builds need existing verified readiness. | Bundled ADB and a verified Air listener. Existing root access is required for Android file changes. |
| Storage | Detects the instance's disk mode. Cleanup uses writable Android app storage. | Air's shared system image has no per-instance read/write toggle. Cleanup uses writable Android app storage. |
| Optional write restriction | An NTFS Everyone deny rule for writes, including your account | Removes write permission bits on the empty folder. Extended ACLs block this operation. |

The cleanup workflow leaves system images, engine patches, configuration locks and tracker settings alone. A locked or busy configuration can block temporary settings. Complete any required engine and root setup in the existing app controls first. The tool stops if it cannot verify a path, port, backup or permission state. A restricted folder can interfere with BlueStacks updates. Restore it before updating if needed.

## Recover and verify

Close the relevant players and choose **Restore backup**. Review the latest outstanding operation, including temporary settings and any player that must start. Recover an interrupted operation before starting new cleanup. Recovery checks the instance identity, backup and original destination. If a file has reappeared or a backup has changed, the tool stops and keeps the conflict for review.

If cleanup stopped after preparation, the review lists temporary settings separately. The tool tries to restore those settings even if file recovery fails. If a new player has joined the installation, close it and explicitly select it with the original players before reviewing shared settings again. Restoring shared settings leaves the new player stopped and its files alone. If an original player was replaced, the old backup remains protected.

- Android file removal moves the selected files to recovery storage on the same device. The tool checks the original path and Android Package Manager separately. A stale registration is reported as incomplete. No forced package uninstall is attempted.
- Host cleanup preserves the original folder and permissions beside the instance before installing an empty replacement. Backups consume storage. Leave recovery files intact until you have verified the result.
- Android may ask you to select the original Home again. The tool removes a replacement only if it can prove that this session installed those exact bytes, the original Home works and no other Android users are affected. Otherwise it leaves the replacement installed and reports what needs attention.
- Local profiles and recovery records are under the operating system's application data folder in `RobThePCGuy/BlueStacksRootGUI/Privacy`. The records identify backups. Exporting a profile does not export or restore instance data.

**Restore BlueStacks defaults** and **Remove block** retain their original, separate functions. Neither restores a debloating backup.
