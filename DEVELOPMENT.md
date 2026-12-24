# TransferChain Secure Storage — developer guide

**Version:** 4.0.0. Provides three separate storage policies in one package on
Android Keystore and iOS Keychain. V1/V2/V3 here are not npm package versions;
they are separate namespaces and access policies within the same plugin.
[Installation and usage](README.md).

## Source map and application boundary

| File                                                   | Role                                                         |
| ------------------------------------------------------ | ------------------------------------------------------------ |
| [www/UltraSecureStorage.js](www/UltraSecureStorage.js) | Cordova Promise bridge and action names                      |
| [Android Java](src/android/UltraSecureStorage.java)    | AES-GCM/Keystore, biometric prompt, native session           |
| [iOS Swift](src/ios/UltraSecureStorage.swift)          | Keychain/LocalAuthentication, native session                 |
| [plugin.xml](plugin.xml)                               | AndroidX Biometric, iOS permission text, native registration |

Call window.UltraSecureStorage after deviceready. The plugin provides its own
Promise bridge and native namespaces.

## Choosing V1, V2, V3

| Policy | Data protection                     | Biometrics' role        | Namespace |
| ------ | ----------------------------------- | ----------------------- | --------- |
| V1     | At-rest protection                  | None                    | V1        |
| V2     | Biometric-bound record access       | Every secret read/write | V2        |
| V3     | At-rest protection + native session | Unlocking the session   | V3        |

Keys written in V1 cannot be read through V2/V3. Select access policy explicitly
by method name; do not automatically fall back to V1 when biometrics fail.

```js
const storage = window.UltraSecureStorage

await storage.set('example-key', 'example-value')
await storage.setBiometric('protected-key', 'example-value', {
  reason: 'Authenticate to protect this value'
})
await storage.configureSession({ timeoutMs: 300000, lockOnBackground: true })
await storage.unlockSession({ reason: 'Unlock this session' })
try {
  await storage.setSession('session-key', 'example-value')
} finally {
  await storage.lockSession()
}
```

The example runs after deviceready. Do not log real secrets or retain them in
long-lived state.

## Methods and missing records

| Policy     | Methods                                                                   |
| ---------- | ------------------------------------------------------------------------- |
| V1         | set, get, getMany, has, remove, clear                                     |
| V2         | setBiometric, getBiometric, hasBiometric, removeBiometric, clearBiometric |
| V3         | setSession, getSession, hasSession, removeSession, clearSession           |
| Session    | configureSession, unlockSession, lockSession, sessionState                |
| Capability | biometricStatus                                                           |

Key is a nonempty string; the native upper bound is 1024. Android String.length
counts UTF-16 units, while iOS String.count counts character clusters; ASCII key
names have the same boundary behavior on both platforms. Add cross-platform
tests when changing Unicode key limits. Value is a string; its native upper
bound is 64 KiB in UTF-8. Empty values are valid. The application serializes
JSON if needed. get/getBiometric/getSession reject missing records with
NotFoundError('Key does not exists!'); they do not return null. has is boolean.
remove/clear are destructive operations on the corresponding namespace.

Bridge validation may throw some errors synchronously before creating a Promise.
Use try/await/catch to handle both synchronous validation and native rejection.
For missing records, the code field is the string NOT_FOUND.

## Android data path

V1/V2/V3 use separate SharedPreferences names and Keystore aliases. AES-256-GCM
uses a new IV on every write and AAD bound to the derived storage key.
SharedPreferences stores versioned encrypted payloads instead of plaintext
values. AAD binds records against copying them under another logical key.

V2 uses a biometricRequired Keystore key and
BiometricPrompt.CryptoObject(Cipher). Cryptography with the corresponding cipher
does not proceed before prompt success. A second simultaneous prompt rejects
with BIOMETRIC_BUSY. AndroidX Biometric is pinned to 1.1.0 in plugin.xml;
preserve API-level distinctions when changing key authorization settings.

V2 has/remove/clear do not decrypt plaintext or request a prompt. clearBiometric
also deletes the Android V2 alias; the next write creates a new key. Do not
silently move data from an enrollment-invalidated key into V1.

## iOS data path

V1 and V3 Keychain accessibility: kSecAttrAccessibleWhenUnlockedThisDeviceOnly.

V2: kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly + biometryCurrentSet. This
policy is tied to the device passcode and enrolled biometric set. Keychain
service names separate versions. Keychain query or access-control changes may
break data access; do not change them without a migration plan for existing
device data. OSStatus results use the existing error mapping.

V3 is not identical to V2's per-operation crypto-bound biometric model. V3 uses
its separate store after the native session gate has been opened.

## V3 lifecycle

configureSession defaults to a 300,000 ms idle timeout; the minimum is 1,000 ms.
lockOnBackground defaults to true. Current code calls touchSession after passing
the session check in a V3 storage method, before the actual storage operation.
Thus a storage request that later fails may also refresh idle time; the duration
is not tied only to successful commits. sessionState queries do not refresh idle
time. Session information lives in native memory; no plaintext record session
cache exists. The only plaintext the plugin ever retains is the Android V1 read
lease memo, which is bounded and explicit ([V1 read lease](#v1-read-lease)).

Explicit lock, idle timeout, enabled background policy, WebView reset and native
lifecycle shutdown lock the session. Process restart does not restore unlocked
state. sessionState is a snapshot for display; native storage methods reapply
authorization decisions.

```mermaid
stateDiagram-v2
  [*] --> Locked
  Locked --> Unlocked: unlockSession + successful biometrics
  Unlocked --> Unlocked: V3 request passing the session check
  Unlocked --> Locked: idle / background / lock / reset
  Locked --> Locked: V3 storage request SESSION_LOCKED
```

## Safe change pattern

When adding an action, update the bridge, Android execute switch, iOS selector
and plugin tests together. Missing records in get-like actions must produce
NOT_FOUND rather than null.

Do not treat cipher/AAD/payload version or Keychain service changes as ordinary
refactoring. Test old-record read compatibility, biometric cancellation, key
invalidation and namespace isolation. Persistent format changes require explicit
migration; calling clear() is not a substitute for migration.

Debugging may use only known native codes and action information. Do not log
preference payloads, keys, secrets or sensitive prompt-result information.
Corrupt ciphertext must not trigger automatic key deletion/data loss.

## Tests and verification

[V1 device helper](tests/js/secure-storage-tests.js),
[V2/V3 helper](tests/js/secure-storage-v2-v3-tests.js), and Android/iOS platform
tests are included. [TESTING](docs/TESTING.md) explains harness and device
requirements. Helpers may erase namespaces; use only a separate test setup.

For each namespace, test CRUD, empty strings, missing get, biometric
cancellation/enrollment, V3 idle/background/reset and IV/AAD behavior. Automated
noninteractive checks do not replace real biometric user flows.

## V3 revocation and pending biometric callbacks

A biometric prompt can finish after the application has locked or reset its
session. A successful result proves the earlier prompt succeeded; it does not
prove that its authorization request is still current.

Android captures sessionGeneration before opening the prompt. Revocation
increments that generation under the same monitor used by the private
completeSessionUnlock commit. A stale callback returns SESSION_LOCKED without
publishing unlocked state. A stale failure also cannot lock a newer generation.
The challenge and proof arrays are owned temporaries and are wiped after use.

iOS captures a UUID generation. lockSessionInternal replaces it; the LAContext
completion checks it before either success or failure changes state. This relies
on Cordova actions, lifecycle notifications and completion publication running
on the main queue. Moving V3 operations to background queues requires an
explicit synchronization design, not just copying the UUID check.

The Android noninteractive regression invokes the private completion guard with
a revoked generation only. It never injects successful authentication. This
verifies rejection at the real commit boundary, but does not replace real
biometric prompt/Keystore tests. Platform test code lives in tests/android and
tests/ios; see [verification instructions](docs/TESTING.md).

## Bounded V1 batch reads

`getMany(keys)` reads 1–16 distinct nonempty keys in input order, returning a
complete `string[]`. Keys retain the native 1024-unit limit and values the
64 KiB UTF-8 limit. Empty strings are valid. Invalid lists, duplicate keys,
invalid native result shapes and unsupported methods reject; there is no
single-read fallback. Any missing item rejects with `NOT_FOUND`; other read
failures reject with `GET_FAILED`. Partial results are never returned.

Only V1 provides this method. Android resolves one Keystore key handle per
batch and authenticates each record independently with its existing IV/AAD/GCM
contract. The handle is operation-local. iOS queries exact V1 Keychain accounts,
one at a time, retaining existing accessibility. No namespace, alias, stored
format, biometric policy, permission or fallback changes. The batch is not an
atomic snapshot across Keychain/Keystore, preferences and an application DB.

Owned Android plaintext bytes and mutable iOS Data are cleared after conversion.
Strings/provider/bridge copies cannot be guaranteed erased. Native cancellation
is unchanged; a consumer must reject stale results after completion.

Host tests cover batch dispatch/results and auth integration. Android direct
instrumentation covers order, empty values, missing positions, malformed input,
AAD swapping and damaged envelopes with unique-key cleanup. Never run clear-all
device helpers against production data. iOS test sources are supplied but this
Linux task has not compiled or executed them. Device speed remains a measurement
gate, not a promised property of batching.

Android batches run at most five independent decrypt lanes on the existing
Cordova executor. The parent never waits on that same executor. First failure
stops new item admission; accepted workers drain before one callback, including
partial submission rejection. Indexed results preserve input order. Plaintext
and result cleanup follow native completion; no new executor or shared Cipher
is introduced. Tests cover a one-thread pool and blocked-worker rejection.

## V1 read lease

Exception to "no plaintext cache", Android V1 only. `beginReadLease()` returns
an opaque lease id and `endReadLease(id)` ends it. iOS has no memo but
implements both actions as an explicit no-op answer (see below). Open a lease
only around a bounded read flow and end it in a `finally` block, so it never
spans idle time. Flows that overlap must share one lease and end it with the
last one, because a second `beginReadLease()` replaces the first. While a lease
is open, `getMany` may answer from a native memo instead of running one hardware
Keystore AES-GCM decrypt per value.

- Entries are keyed by the V1 storage key and hold the exact stored envelope
  (`{v,iv,ct}`) they were decrypted from. `getMany` still reads the current
  envelope from SharedPreferences on every call and uses the memo only when it is
  byte-identical; any write (fresh IV), tamper or swap misses and decrypts as
  before. `set`/`remove` drop the entry, `clear` empties the memo. At most 16
  entries; V2, V3 and single `get` never use it.
- Plaintext is held as `byte[]`, never `String`, and zero-filled when wiped.
- The memo is wiped on `endReadLease`, `onPause` (regardless of
  `lockOnBackground`), `onReset`, `onDestroy`, session lock, after 30 s without
  use (idle) and 15 min after `beginReadLease` (hard limit, not extended by use).
  A main-thread timer enforces both limits when no read arrives. A new
  `beginReadLease` wipes and replaces the previous lease; an unknown or stale id
  in `endReadLease` does nothing. Nothing is written to disk; process death
  discards it.
- Stored format, AES-GCM behavior, error codes (`NOT_FOUND`, `GET_FAILED`) and
  `getMany` semantics are unchanged.
- iOS implements an explicit no-op answer: `beginReadLease` answers OK with no
  id and `endReadLease` answers OK, with no Keychain or crypto access and no
  state. The facade resolves the missing id to `null`, which the app treats as
  "no lease": every release is a no-op and reads use the normal Keychain path.
  Both actions must exist on every platform: cordova-ios never calls back for a
  missing selector, so a missing action leaves the JS promise pending forever
  and hangs restore and load. A parity test checks that every action the facade
  can exec has an iOS selector. An older Android build without these actions
  rejects the call and the JS caller treats it as a no-op; iOS never rejects an
  unknown action, so it must implement them.
- Tests: Android instrumentation (`SecureStoragePluginTest`) injects the lease
  clock by reflection and counts decrypts; host tests cover the bridge mapping.
  iOS XCTest (`SecureStoragePluginTests`) checks that both actions answer OK;
  the JS parity test checks every facade action has an iOS selector.

## Native V1 mutation observer — additive host integration

NativeMutationObserver is a native-only single-owner metadata listener, not a
Cordova action. It receives the logical key (null for clear), never the value;
application-specific key selection lives in the host. V1 set/remove/clear begin
before their write attempt and close the returned token in finally on all paths.
Without a listener existing behavior is unchanged. Observer failures reject
before writing; replacement by a different listener is rejected. No V2/V3
selection, cipher/key/AAD/namespace or public storage signature changes.

### iOS mutation gate

The iOS side has the same hook as an optional gate. The host names its native classes
in config.xml:

| Preference                       | Value                                               |
| -------------------------------- | --------------------------------------------------- |
| `SecureStorageMutationAuthority` | class with static `prepare:`, `begin`, `invalidate` |
| `SecureStorageMutationToken`     | class that `begin` returns; it has `finish`         |
| `SecureStorageMutationContext`   | string passed to `prepare:`                         |

V1 set/remove/clear call `begin` before the write and `finish` after it. `prepare:`,
`finish` and `invalidate` answer with a boolean NSNumber. Without all three preferences
there is no gate. When at least one is set the gate is mandatory: a missing preference,
an unknown class or any other answer rejects the write.

A host that needs the gate must check at build time that the three preferences are
present, because removing all of them turns it off.

### iOS V2 replacement and existence failures

An authenticated V2 write updates only the value of an existing item, preserving
its biometric ACL. Only `errSecItemNotFound` allows a new current-biometry,
passcode-set, device-only item. Failed updates never delete the old item.
A noninteractive existence probe returns false only for `errSecItemNotFound`;
other OS failures propagate through the existing biometric GET/HAS failure codes.
`errSecInteractionNotAllowed` means possible existence, never read authorization.
The namespace, stored format and public bridge signatures remain unchanged.
