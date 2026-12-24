import XCTest
import UIKit
import Security
import LocalAuthentication
import Cordova
import CryptoTestSupport
@testable import NativeCryptoPlugins

@objc(StorageTestAuthority)
private final class StorageTestAuthority: NSObject {
    static var ready = true
    static var token: () -> NSObject? = { StorageTestToken() }
    @objc(prepare:) static func prepare(_ context: Any) -> NSNumber {
        NSNumber(value: ready && context as? String == "synthetic")
    }
    @objc(begin) static func begin() -> NSObject? { token() }
    @objc(invalidate) static func invalidate() -> NSNumber { NSNumber(value: true) }
}

@objc(StorageTestToken)
private final class StorageTestToken: NSObject {
    static var finished = true
    @objc(finish) func finish() -> NSNumber { NSNumber(value: Self.finished) }
}

// Only synthetic, uniquely named records are touched. No clear-all action is used.
final class SecureStoragePluginTests: XCTestCase {
    func testMutationGateIsOptionalButFailsClosedWhenConfigured() throws {
        typealias Gate = UltraSecureStorage.MutationGate
        let authority = "StorageTestAuthority", token = "StorageTestToken", context = "synthetic"
        defer {
            StorageTestAuthority.ready = true
            StorageTestAuthority.token = { StorageTestToken() }
            StorageTestToken.finished = true
        }

        let open = Gate(authority: nil, token: nil, context: nil)
        XCTAssertNil(try open.begin())
        XCTAssertNoThrow(try open.finish(nil))
        XCTAssertNoThrow(try open.invalidate())

        let gate = Gate(authority: authority, token: token, context: context)
        XCTAssertNoThrow(try gate.finish(XCTUnwrap(try gate.begin())))
        XCTAssertNoThrow(try gate.invalidate())

        for incomplete in [
            Gate(authority: nil, token: token, context: context),
            Gate(authority: authority, token: nil, context: context),
            Gate(authority: authority, token: token, context: nil),
            Gate(authority: "MissingAuthority", token: token, context: context),
            Gate(authority: authority, token: "MissingToken", context: context),
            Gate(authority: authority, token: token, context: "other")
        ] {
            XCTAssertThrowsError(try incomplete.begin())
        }

        StorageTestToken.finished = false
        XCTAssertThrowsError(try gate.finish(XCTUnwrap(try gate.begin())))
        StorageTestAuthority.token = { NSObject() }
        XCTAssertThrowsError(try gate.begin())
        StorageTestAuthority.token = { nil }
        XCTAssertThrowsError(try gate.begin())
        StorageTestAuthority.ready = false
        XCTAssertThrowsError(try gate.begin())
        XCTAssertThrowsError(try gate.invalidate())
    }

    func testBiometricProbeDistinguishesAbsenceFromFailures() throws {
        let plugin = UltraSecureStorage()
        for status in [errSecSuccess, errSecInteractionNotAllowed] {
            XCTAssertTrue(try plugin.biometricItemExists("synthetic", copyMatching: { _ in status }))
        }
        XCTAssertFalse(try plugin.biometricItemExists("synthetic", copyMatching: { _ in errSecItemNotFound }))
        for status in [errSecAuthFailed, errSecMissingEntitlement, errSecNotAvailable] {
            XCTAssertThrowsError(try plugin.biometricItemExists("synthetic", copyMatching: { _ in status }))
        }
    }

    func testBiometricUpdateNeverInsertsAfterPermissionFailure() throws {
        let plugin = UltraSecureStorage()
        let context = LAContext()
        for status in [errSecAuthFailed, errSecInteractionNotAllowed, errSecMissingEntitlement] {
            XCTAssertThrowsError(try plugin.replaceBiometricItem(
                key: "synthetic", data: Data("replacement".utf8), context: context,
                update: { query, attributes in
                    let values = query as NSDictionary
                    XCTAssertTrue(values[kSecUseAuthenticationContext] as? LAContext === context)
                    XCTAssertNil((attributes as NSDictionary)[kSecAttrAccessControl])
                    return status
                }, add: { _ in XCTFail("Failure must not insert or replace"); return errSecSuccess }))
        }
    }

    func testBiometricSuccessfulUpdatePreservesAccessControl() throws {
        try UltraSecureStorage().replaceBiometricItem(
            key: "synthetic", data: Data("replacement".utf8), context: LAContext(),
            update: { _, attributes in
                XCTAssertEqual((attributes as NSDictionary).count, 1)
                XCTAssertNotNil((attributes as NSDictionary)[kSecValueData])
                return errSecSuccess
            }, add: { _ in XCTFail("Existing item must not be added"); return errSecSuccess })
    }

    func testBiometricMissingItemAddFailurePropagates() throws {
        var added = false
        XCTAssertThrowsError(try UltraSecureStorage().replaceBiometricItem(
            key: "synthetic", data: Data("new".utf8), context: LAContext(),
            update: { _, _ in errSecItemNotFound }, add: { query in
                added = true
                XCTAssertNotNil((query as NSDictionary)[kSecAttrAccessControl])
                return errSecDuplicateItem
            }))
        XCTAssertTrue(added)
    }

    private func invoke(_ plugin: UltraSecureStorage, _ action: String, _ args: [Any]) throws -> CDVPluginResult {
        let done = expectation(description: action)
        done.assertForOverFulfill = true
        let delegate = CryptoTestDelegate()
        var captured: CDVPluginResult?
        delegate.onResult = { result in captured = result; done.fulfill() }
        plugin.commandDelegate = delegate
        let command = CDVInvokedUrlCommand(arguments: args, callbackId: "test-storage",
            className: "UltraSecureStorage", methodName: action)
        _ = plugin.perform(NSSelectorFromString(action + ":"), with: command)
        wait(for: [done], timeout: 10)
        return try XCTUnwrap(captured)
    }

    private func ok(_ plugin: UltraSecureStorage, _ action: String, _ args: [Any]) throws -> CDVPluginResult {
        let result = try invoke(plugin, action, args)
        XCTAssertEqual(result.status.intValue, Int(CDVCommandStatus_OK.rawValue))
        return result
    }

    private func reject(_ plugin: UltraSecureStorage, _ action: String, _ args: [Any], _ code: String) throws {
        let result = try invoke(plugin, action, args)
        XCTAssertEqual(result.status.intValue, Int(CDVCommandStatus_ERROR.rawValue))
        let error = try XCTUnwrap(result.message as? [String: Any])
        XCTAssertEqual(error["code"] as? String, code)
    }

    func testV1RoundtripOverwriteMissingAndNamespaceIsolation() throws {
        let plugin = UltraSecureStorage()
        let key = "native-test-" + UUID().uuidString
        defer { _ = try? ok(plugin, "remove", [key]) }
        try reject(plugin, "get", [key], "NOT_FOUND")
        _ = try ok(plugin, "set", [key, "synthetic-one"])
        XCTAssertEqual(try ok(plugin, "get", [key]).message as? String, "synthetic-one")
        _ = try ok(plugin, "set", [key, "synthetic-two"])
        XCTAssertEqual(try ok(plugin, "get", [key]).message as? String, "synthetic-two")
        XCTAssertEqual(try ok(plugin, "hasBiometric", [key]).message as? Bool, false)
        try reject(plugin, "getSession", [key], "SESSION_LOCKED")
        _ = try ok(plugin, "remove", [key])
        try reject(plugin, "get", [key], "NOT_FOUND")
    }

    func testV1ReadLeaseActionsAlwaysAnswerOKWithoutALease() throws {
        let plugin = UltraSecureStorage()
        // iOS has no memo: begin answers OK with no lease id and end answers OK.
        // A missing selector would never call back and hang the JS promise.
        XCTAssertNil(try ok(plugin, "beginReadLease", []).message)
        XCTAssertNil(try ok(plugin, "endReadLease", ["synthetic-lease"]).message)
        XCTAssertNil(try ok(plugin, "endReadLease", []).message)
    }

    func testV2MissingAndInvalidInputWithoutPrompt() throws {
        let plugin = UltraSecureStorage()
        let key = "native-test-" + UUID().uuidString
        defer { _ = try? ok(plugin, "removeBiometric", [key]) }
        XCTAssertEqual(try ok(plugin, "hasBiometric", [key]).message as? Bool, false)
        try reject(plugin, "getBiometric", [key], "NOT_FOUND")
        let invalid = try invoke(plugin, "setBiometric", ["", "synthetic"])
        XCTAssertEqual(invalid.status.intValue, Int(CDVCommandStatus_ERROR.rawValue))
    }

    func testV1BatchOrderEmptyMissingAndMalformed() throws {
        let plugin = UltraSecureStorage()
        let first = "native-test-" + UUID().uuidString
        let second = "native-test-" + UUID().uuidString
        let absent = "native-test-" + UUID().uuidString
        defer {
            _ = try? ok(plugin, "remove", [first])
            _ = try? ok(plugin, "remove", [second])
        }
        _ = try ok(plugin, "set", [first, ""])
        _ = try ok(plugin, "set", [second, "synthetic-second"])
        XCTAssertEqual(try ok(plugin, "getMany", [[second, first]]).message as? [String], ["synthetic-second", ""])
        for keys in [[absent, first], [first, absent]] {
            try reject(plugin, "getMany", [keys], "NOT_FOUND")
        }
        let malformed: [[Any]] = [[], [first, first], [7], [NSNull()], [""], Array(0..<17)]
        for keys in malformed {
            try reject(plugin, "getMany", [keys], "GET_FAILED")
        }
        try reject(plugin, "getMany", ["invalid"], "GET_FAILED")
        try reject(plugin, "getMany", [[first], "extra"], "GET_FAILED")
        XCTAssertEqual(try ok(plugin, "getMany", [[first]]).message as? [String], [""])
    }

    @MainActor
    func testV3LockedCRUDMinimumTimeoutAndReset() throws {
        let plugin = UltraSecureStorage()
        // Cordova registers its delegate before pluginInitialize. Preserve that
        // lifecycle in this direct fixture; each command gets its own delegate.
        let initializationDelegate = CryptoTestDelegate()
        plugin.commandDelegate = initializationDelegate
        withExtendedLifetime(initializationDelegate) { plugin.pluginInitialize() }
        let key = "native-test-" + UUID().uuidString
        let state = try XCTUnwrap(try ok(plugin, "sessionState", []).message as? [String: Any])
        XCTAssertEqual(state["unlocked"] as? Bool, false)
        XCTAssertEqual(state["remainingMs"] as? Int, 0)
        let configured = try XCTUnwrap(try ok(plugin, "configureSession", [["timeoutMs": -1, "lockOnBackground": true]]).message as? [String: Any])
        XCTAssertEqual(configured["timeoutMs"] as? Int, 1000)
        for action in ["getSession", "setSession", "hasSession", "removeSession"] {
            try reject(plugin, action, [key, "synthetic"], "SESSION_LOCKED")
        }
        NotificationCenter.default.post(name: UIApplication.didEnterBackgroundNotification, object: nil)
        let background = try XCTUnwrap(try ok(plugin, "sessionState", []).message as? [String: Any])
        XCTAssertEqual(background["unlocked"] as? Bool, false)
        plugin.onReset()
        let reset = try XCTUnwrap(try ok(plugin, "sessionState", []).message as? [String: Any])
        XCTAssertEqual(reset["unlocked"] as? Bool, false)
    }

    func testParallelV1DistinctKeys() throws {
        let keys = (0..<4).map { _ in "native-test-" + UUID().uuidString }
        let plugins = keys.map { _ in UltraSecureStorage() }
        let delegates = keys.map { _ in CryptoTestDelegate() }
        defer {
            for index in keys.indices { _ = try? ok(plugins[index], "remove", [keys[index]]) }
        }
        let writes = expectation(description: "parallel unique writes")
        writes.expectedFulfillmentCount = keys.count
        writes.assertForOverFulfill = true
        for index in keys.indices {
            delegates[index].onResult = { result in
                XCTAssertEqual(result.status.intValue, Int(CDVCommandStatus_OK.rawValue))
                writes.fulfill()
            }
            plugins[index].commandDelegate = delegates[index]
            let command = try XCTUnwrap(CDVInvokedUrlCommand(arguments: [keys[index], "synthetic-" + String(index)],
                callbackId: "write-" + String(index), className: "UltraSecureStorage", methodName: "set"))
            DispatchQueue.global().async { plugins[index].set(command) }
        }
        wait(for: [writes], timeout: 10)
        for index in keys.indices {
            XCTAssertEqual(try ok(plugins[index], "get", [keys[index]]).message as? String, "synthetic-" + String(index))
        }
        withExtendedLifetime(delegates) {}
    }

    func testInteractiveBiometricSuccessCancelExpiryAndCrossVersionWrites() throws {
        throw XCTSkip("Requires enrolled biometric interactive device harness; no injected unlocked state")
    }
}
