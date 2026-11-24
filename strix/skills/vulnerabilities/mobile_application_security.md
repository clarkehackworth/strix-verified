---
name: mobile_application_security
description: Mobile client security from source (React Native, Android, iOS) — exported components and intent input, share/file-provider path traversal, deep-link and URL-scheme handlers, tokens in logs and insecure storage, WebView bridges, and rendering untrusted or model-written content
---

# Mobile Application Security

White-box class: one owner whenever a repository contains `android/`, `ios/`,
an `AndroidManifest.xml`, an `Info.plist`, or a React Native / Expo / Flutter
app. The attacker is usually another app on the device, a link the victim
taps, or a person with access to device logs or backups, not a network peer.
Review the native code as well as the JavaScript: React Native apps keep their
share handlers, storage bridges and logging in Java/Kotlin and Objective-C/Swift.

## Checklist

1. **Exported components (Android).** Every `activity`, `service`, `receiver`
   and `provider` with `exported="true"` or an `<intent-filter>`: what extras,
   data URIs and `ClipData` it reads, and whether it trusts them.
2. **Shared files.** `SEND` / `SEND_MULTIPLE` handlers and content providers
   that build a path from `OpenableColumns.DISPLAY_NAME`, a URI segment or an
   extra (`new File(dir, name)`) without normalizing: `../` writes into the
   app's private storage, overwriting databases, prefs or code caches.
   `FileProvider` paths covering more than they need.
3. **Deep links and URL schemes.** Every route the link registry accepts: does
   a parameter trigger an action without a confirmation step (send a message,
   submit a prompt to an assistant, change settings, open an arbitrary URL in
   an authenticated WebView)? Universal/App Link verification
   (`autoVerify`, `apple-app-site-association`).
4. **Secrets at rest and in logs.** `NSLog`, `Log.d`, `console.log` of tokens or
   PII (device logs reach sysdiagnose, MDM, crash tools); tokens in
   `AsyncStorage`, `SharedPreferences`, `NSUserDefaults` or shared app-group
   containers instead of Keychain/Keystore; backups (`allowBackup`).
5. **WebViews.** `javaScriptEnabled` with `addJavascriptInterface` or an RN
   `onMessage` bridge reachable from remote content; `originWhitelist={['*']}`;
   file access from file URLs.
6. **Untrusted content rendering.** Markdown/HTML renderers that auto-load
   remote images or open any link scheme. Content written by an LLM or another
   user counts as untrusted: an auto-loaded image URL is a zero-click
   exfiltration channel.
7. **Transport.** Cleartext allowed (`usesCleartextTraffic`,
   `NSAllowsArbitraryLoads`), custom trust managers, missing pinning only where
   the threat model calls for it.

## Validation

Prove from source with the exact entry point (manifest entry, route, renderer
rule) and the sink line. Where an emulator or device is available, a single
`adb shell am start` / `xcrun simctl openurl` reproduction is strong evidence;
never install anything on a user's device. State the attacker: installed app,
tapped link, or physical/log access, and grade severity by it.

## False Positives

- Components that are exported but check the caller's signature permission.
- File names passed through `File(name).getName()` or a strict allowlist.
- Logging compiled out of release builds (check the build configuration, not
  the comment).
