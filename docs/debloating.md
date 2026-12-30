# Debloating in Privacy

Keep an independent backup of any instance you care about. Removing Android files requires verified root. A supported player can still set up Home and clean its promotional folders without root.

## Review a cleanup

1. Open **Privacy**. Tick one or more instances in **Debloating**. The radio buttons for the in-guest tracker block are independent.
2. Choose a profile and select **Preview cleanup**. Preview reads the current configuration, player, Android package records and selected paths. You can close the review without applying anything.
3. If Android is unavailable, review **Prepare and preview** first. This can start a player, connect its bundled ADB and temporarily change supported settings. Select every affected instance before a shared change. The app never checks another instance for you.
4. Check the final list for each instance, including skipped packages, file paths, shutdown, permissions and any Home change. Approve only the actions you want. A change in ownership, scope or files can invalidate the review.
5. Read the results. **Retry failed** selects only instances that still need attention and opens a fresh review. If a change requires additional instances, you must select them explicitly.

A failure blocks dependent changes. Independent, verified instances can continue. A same-storage backup lets the tool reverse changes, but it cannot recover a deleted instance or a lost drive.

![Example review showing the selected Home change, folders and Android access requirements](screenshots/privacy-review.png)

## Choose what to remove

| Profile | Candidates |
| --- | --- |
| Essential Debloat | Advertising and promotional apps, plus the five promotional folders |
| Extended Debloat | Essential and all other verified optional catalog apps, including Home, accounts and billing when safe |
| Advanced | Individual package, file type, folder and permission choices for this session |
| Custom | Named choices saved on this computer, with JSON import and export through **Profiles** |

**Extended Debloat** is selected when you first open Privacy. Both presets select APK files, compiled code and **Restrict future writes to the selected folders**. Windows denies writes and deletion on each replacement folder to Everyone, including you. macOS removes write permissions. This can affect BlueStacks updates. Clear the restriction in **Customize** if the player should continue writing to these folders.

Some Windows players recreate an empty `Flyers` folder on startup. The [parent directory can grant deletion rights](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-deletefilew) even when the folder itself denies deletion. When the review lists a zero-byte guard, the app places a single read-only `.bst-root-gui-….guard` file inside the new `Flyers` folder to help keep the folder in place at startup. It leaves the parent permissions unchanged. **Restore backup** verifies the folder and file identities before removing the guard. Unexpected files or changes block recovery.

**Application data** starts off. It may include sign-in state, downloaded assets or local game progress. Keep it unchecked to preserve them.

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

**Automatically download, install, and set KISS Launcher as default** starts on for Extended Debloat. In **Customize**, it follows the effective selection of `com.uncube.launcher3`. Protecting or excluding Launcher 3 removes that trigger. Turning off all guest file operations suppresses launcher work. A manual choice stays in effect until you select **Use automatic rules**. Saved choices carry over to your next session. Older profiles keep automatic downloads off until you opt in.

1. The preview checks the current Home for each selected Android user 0. The app keeps a working third-party default. It can reuse an installed, enabled KISS launcher. Android's temporary Settings fallback cannot replace a launcher.
2. When a download is needed, the app checks [F-Droid’s signed repository metadata](https://f-droid.org/en/docs/All_our_APIs/) and chooses the latest stable [KISS Launcher](https://f-droid.org/packages/fr.neamar.kiss/) compatible with the player's Android version and CPU. Preview may download the signed index. The app checks the repository signing key, freshness, index digest, APK signer and file hash. A release change after review requires a new preview.
3. On approval, the app verifies the downloaded APK, installs it through Android and checks the installed bytes. It asks Android to assign the Home activity. If Home Settings opens, select the reviewed launcher in the player. The app verifies the default and foreground activity repeatedly, including immediately before moving any original Home files.
4. Some BlueStacks builds reset Home to Launcher 3 at startup. When its APK is selected for removal but protected as a system app or unavailable for file cleanup, the review can offer a reversible [Android user setting](https://developer.android.com/tools/adb) for the verified system package `com.uncube.launcher3`. Only after the replacement works does the app disable Launcher 3 for user 0. It checks Home again and keeps the original APK and data. **Restore backup** restores the earlier enabled state before switching Home back.
5. If a replacement fails, the app attempts to restore its previous default and verify it in the foreground. Independent steps can continue after verified recovery. An unresolved recovery blocks further changes on that player until **Restore backup** succeeds.

**Get KISS** saves the current verified stable release for a separate review. Choose a new filename. **Local APK** takes precedence when a replacement is needed. Use **Clear local APK** to return to the profile choice. Check the package, signer and digest before approving a local file. APKs outside the verified KISS catalog require [Android SDK Build Tools](https://developer.android.com/tools/releases/build-tools) and Java for manifest and [signature verification](https://developer.android.com/tools/apksigner). An installed app is never overwritten.

On a player without verified root, Android can still install and configure Home. The report lists skipped guest file operations as **Incomplete**. Host folder cleanup can proceed after the player stops. If a download fails, check the connection, system clock and available space, then retry or choose a verified local file. Interrupted transfers retry within time and size limits. Canceling a transfer stops pending F-Droid work and preserves existing files. Other reviewed cleanup may still run.

If **Get KISS** reports a missing HTTPS file, repair the app installation or use a verified local APK. A retry alone cannot restore a missing runtime file. If KISS is already installed but disabled, enable it as a Home app in Android settings or choose another working Home, then preview again.

## Platform behavior

| Capability | Windows | macOS |
| --- | --- | --- |
| Installation | Supported registry editions with an identified Engine directory and player | BlueStacks Air bundle and shared configuration on Apple Silicon |
| Android access | Bundled ADB and verified player port. Classic builds may temporarily enable Native Root. Patch-mode builds need existing verified readiness. | Bundled ADB and a verified Air listener. Existing root access is required for Android file changes. |
| Storage | Detects the instance's disk mode. Cleanup uses writable Android app storage. | Air's shared system image has no per-instance read/write toggle. Cleanup uses writable Android app storage. |
| Optional write restriction | An NTFS Everyone deny rule on each selected replacement folder. A guarded Flyers folder holds one empty file. | Removes write permission bits on the empty folder. Extended ACLs block this operation. |

The cleanup workflow leaves system images, engine patches, configuration locks and tracker settings alone. A locked or busy configuration can block temporary settings. Complete any required engine and root setup in the existing app controls first. The tool stops if it cannot verify a path, port, backup or permission state. A restricted folder can interfere with BlueStacks updates. Restore it before updating if needed.

## Recover and verify

Close the relevant players and choose **Restore backup**. Review the latest outstanding operation, including temporary settings and any player that must start. Recover an interrupted operation before starting new cleanup. Recovery checks the instance identity, backup and original destination. If a file has reappeared or a backup has changed, the tool stops and keeps the conflict for review.

If cleanup stopped after preparation, the review lists temporary settings separately. The tool tries to restore those settings even if file recovery fails. If a new player has joined the installation, close it and explicitly select it with the original players before reviewing shared settings again. Restoring shared settings leaves the new player stopped and its files alone. If an original player was replaced, the old backup remains protected.

- Android file removal moves the selected files to recovery storage on the same device. The tool checks the original path and Android Package Manager separately. A stale registration is reported as incomplete. No forced package uninstall is attempted.
- Host cleanup preserves the original folder and permissions beside the instance before installing a replacement. Backups consume storage. Leave the guard file and recovery files intact until you have verified the result.
- Android may ask you to select the original Home again. The tool removes a replacement only if it can prove that this session installed those exact bytes, the original Home works and no other Android users are affected. Otherwise it leaves the replacement installed and reports what needs attention.
- Local profiles and recovery records are under the operating system's application data folder in `RobThePCGuy/BlueStacksRootGUI/Privacy`. The records identify backups. Exporting a profile does not export or restore instance data.

**Restore BlueStacks defaults** and **Remove block** retain their original, separate functions. Neither restores a debloating backup.
