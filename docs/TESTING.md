# Test layout and verification

Paths below are relative to the plugin root. Run tests in a disposable Cordova
test host containing this plugin; never use production credentials.

## JavaScript bridge tests

With Node.js and Mocha available in your development toolchain, run from the
plugin root:

```sh
pnpm exec mocha --no-config tests/js/bridge.test.js
```

These tests load the shipped www bridge with mocked Cordova callbacks. They check
the separation of V1, V2 and V3 actions, input checks, missing values, error codes
and session settings. They do not execute Keystore, Keychain or biometrics.

## Cordova JavaScript tests

Load tests/js/secure-storage-tests.js or secure-storage-v2-v3-tests.js in a
dedicated Cordova test host and invoke the exported helper after deviceready,
following the comments in each file. These are device helpers, not Mocha suites.
They can clear namespaces; use only disposable test data.
Android inspection helpers are in tests/android/.

## Android and iOS

- tests/android/ contains Android instrumentation sources. Configure the test
  host with Cordova, the plugin and AndroidX test dependencies, and add these
  sources to its androidTest source set. Build and execute the selected
  instrumentation suite on an emulator or device.
- tests/ios/ contains XCTest sources and test support. Configure a Cordova test
  host and the required support module in Xcode, include the plugin sources and
  run the selected suite on macOS with a simulator or device.

The package provides test sources, not a standalone Gradle/Xcode test project or
application-level runner commands. Check the imports and support files when
configuring your host. Compilation and test-source preparation are not proof of
execution. Run validation jobs serially.

Storage suites use synthetic keys and per-key cleanup. Configure Keychain
entitlements for the iOS host. Real biometric success/cancellation, enrollment
changes and expiry after unlock require explicit interactive scenarios. A
skipped biometric case must remain reported as skipped; never add an
authentication bypass to production for a test.

See [README security results](../README.md#security) for recorded validation and
its limits, and [DEVELOPMENT.md](../DEVELOPMENT.md) for native invariants.

## Bounded V1 batch reads

Host tests check ordered dispatch, empty values, malformed keys/results and
unsupported-native failure without fallback. Android direct instrumentation
covers missing positions, malformed lists, duplicates/limits, swapped AAD,
damaged envelopes and recovery after failure. Only unique synthetic keys are
removed; never run clear-all helpers against production data. iOS test sources
cover order, empty/missing values and malformed inputs; they were not compiled
or executed in this Linux task. Native cancellation remains unchanged; caller
stale-result fences are exercised separately in application auth tests.
See [API contract](API.md#bounded-v1-batch-reads) and
[ownership](../DEVELOPMENT.md#bounded-v1-batch-reads). Actual device speed is a
measurement gate, not a batching guarantee.

## iOS biometric write failure regressions

The synthetic XCTest cases inject Keychain call statuses to cover failed updates,
successful value-only updates, missing-item add failure and existence errors. They
never access real account records. Existing-item updates retain their ACL; only
`errSecItemNotFound` permits insertion. These tests do not prove real biometric
prompt, enrollment invalidation or device Keychain behavior; retain physical-device
acceptance for those cases.
