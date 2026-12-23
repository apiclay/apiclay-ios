import Foundation
#if canImport(Security)
import Security
#endif
#if canImport(DeviceCheck)
import DeviceCheck
#endif
#if canImport(CryptoKit)
import CryptoKit
#endif

/// ApiClay iOS / Apple SDK.
///
/// Production hardening:
///   - Zero force-unwraps (`!`); strict `appId`, HTTPS-only `baseURL`, anti-traversal `route`, and header validation.
///   - Ephemeral `URLSession` (no disk `Cache.db` persistence of authenticated responses) with explicit timeouts.
///   - Keychain-backed 7-day pass & App Attest `keyId` persistence (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`).
///   - Native Apple App Attest (`DCAppAttestService` + `SHA256(nonce)` `clientDataHash`) for `/device` and `/swap`.
///   - Actor reentrancy singleflight coalescing (prevents cold-start/swap registration stampedes).
///   - Proactive 24h `/v1/client-apps/swap` with server `Date` clock-skew offset, `ATTESTATION_REQUIRED` & `AUTH_FAILED` recovery.
///   - Full HTTP methods (`GET`/`HEAD`/`POST`/`PUT`/`PATCH`/`DELETE`), 256 KiB body guard, `X-ApiClay-App-Version`,
///     structured `{code, message}` errors, RFC 9110 `Retry-After` parsing, and non-blocking per-second pacing.

public struct PassRecord: Codable, Sendable, Equatable {
    public let pass: String
    public let deviceId: String
    public let expiresAt: TimeInterval
    public let perSecondLimit: Int
    public let attested: Bool

    public init(pass: String, deviceId: String, expiresAt: TimeInterval, perSecondLimit: Int, attested: Bool) {
        self.pass = pass
        self.deviceId = deviceId
        self.expiresAt = expiresAt
        self.perSecondLimit = max(1, perSecondLimit)
        self.attested = attested
    }
}

public enum AttestationMode: String, Sendable {
    case auto
    case required
    case off
}

public protocol ApiClayPassStore: Sendable {
    func load(key: String) -> PassRecord?
    func save(key: String, record: PassRecord)
    func clear(key: String)
    func loadString(key: String) -> String?
    func saveString(key: String, value: String)
    func clearString(key: String)
}

public final class InMemoryPassStore: ApiClayPassStore, @unchecked Sendable {
    private let lock = NSLock()
    private var records: [String: PassRecord] = [:]
    private var strings: [String: String] = [:]

    public init() {}

    public func load(key: String) -> PassRecord? {
        lock.lock()
        defer { lock.unlock() }
        return records[key]
    }

    public func save(key: String, record: PassRecord) {
        lock.lock()
        defer { lock.unlock() }
        records[key] = record
    }

    public func clear(key: String) {
        lock.lock()
        defer { lock.unlock() }
        records.removeValue(forKey: key)
    }

    public func loadString(key: String) -> String? {
        lock.lock()
        defer { lock.unlock() }
        return strings[key]
    }

    public func saveString(key: String, value: String) {
        lock.lock()
        defer { lock.unlock() }
        strings[key] = value
    }

    public func clearString(key: String) {
        lock.lock()
        defer { lock.unlock() }
        strings.removeValue(forKey: key)
    }
}

#if canImport(Security)
public final class KeychainPassStore: ApiClayPassStore, @unchecked Sendable {
    private let service: String

    public init(service: String = "com.apiclay.sdk.pass") {
        self.service = service
    }

    public func load(key: String) -> PassRecord? {
        guard let raw = readData(account: key) else { return nil }
        return try? JSONDecoder().decode(PassRecord.self, from: raw)
    }

    public func save(key: String, record: PassRecord) {
        guard let data = try? JSONEncoder().encode(record) else { return }
        writeData(account: key, data: data)
    }

    public func clear(key: String) {
        deleteItem(account: key)
    }

    public func loadString(key: String) -> String? {
        guard let data = readData(account: key) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    public func saveString(key: String, value: String) {
        guard let data = value.data(using: .utf8) else { return }
        writeData(account: key, data: data)
    }

    public func clearString(key: String) {
        deleteItem(account: key)
    }

    private func readData(account: String) -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess else { return nil }
        return result as? Data
    }

    private func writeData(account: String, data: Data) {
        let baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let attrs: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let updateStatus = SecItemUpdate(baseQuery as CFDictionary, attrs as CFDictionary)
        if updateStatus == errSecItemNotFound {
            var addQuery = baseQuery
            addQuery.merge(attrs) { _, new in new }
            _ = SecItemAdd(addQuery as CFDictionary, nil)
        }
    }

    private func deleteItem(account: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        _ = SecItemDelete(query as CFDictionary)
    }
}
#endif

public protocol ApiClayAttestationProvider: Sendable {
    var isSupported: Bool { get }
    func attestRegistration(nonce: String, appId: String) async throws -> [String: String]
    func attestSwap(nonce: String, appId: String, deviceId: String) async throws -> [String: String]
    func resetKey(appId: String) async
}

#if canImport(DeviceCheck) && canImport(CryptoKit)
/// Native Apple App Attest implementation:
///   - `clientDataHash = SHA256(UTF8(nonce))`
///   - Registration payload: `{"key_id": "<base64>", "attestation_object": "<base64>"}`
///   - Swap payload: `{"assertion": "<base64>"}`
public final class AppleAppAttestProvider: ApiClayAttestationProvider, @unchecked Sendable {
    private let store: ApiClayPassStore

    public init(store: ApiClayPassStore) {
        self.store = store
    }

    public var isSupported: Bool {
        DCAppAttestService.shared.isSupported
    }

    private func keyAccount(_ appId: String) -> String {
        "apiclay_appattest_key_v1:\(appId)"
    }

    public func attestRegistration(nonce: String, appId: String) async throws -> [String: String] {
        guard DCAppAttestService.shared.isSupported else {
            throw ApiClay.SDKError.attestationFailed("Apple App Attest is not supported on this device")
        }
        let keyId = try await DCAppAttestService.shared.generateKey()
        let clientDataHash = Data(SHA256.hash(data: Data(nonce.utf8)))
        let attestationObject = try await DCAppAttestService.shared.attestKey(keyId, clientDataHash: clientDataHash)
        store.saveString(key: keyAccount(appId), value: keyId)
        return [
            "key_id": keyId,
            "attestation_object": attestationObject.base64EncodedString(),
        ]
    }

    public func attestSwap(nonce: String, appId: String, deviceId: String) async throws -> [String: String] {
        guard DCAppAttestService.shared.isSupported else {
            throw ApiClay.SDKError.attestationFailed("Apple App Attest is not supported on this device")
        }
        guard let keyId = store.loadString(key: keyAccount(appId)), !keyId.isEmpty else {
            throw ApiClay.SDKError.attestationRequired("Missing App Attest key; re-register")
        }
        let clientDataHash = Data(SHA256.hash(data: Data(nonce.utf8)))
        let assertion = try await DCAppAttestService.shared.generateAssertion(keyId, clientDataHash: clientDataHash)
        return ["assertion": assertion.base64EncodedString()]
    }

    public func resetKey(appId: String) async {
        store.clearString(key: keyAccount(appId))
    }
}
#endif

public actor ApiClay {
    public static let shared = ApiClay()
    public static let defaultBaseURL = "https://api.apiclay.com"
    public static let maxBodyBytes = 256 * 1024
    private static let swapBeforeExpirySec: TimeInterval = 86_400
    private static let fallbackPassTTLSec: TimeInterval = 7 * 86_400
    private static let swapBackoffBaseSec: TimeInterval = 10
    private static let swapBackoffMaxSec: TimeInterval = 1800
    private static let swapBackoffJitterCapSec: TimeInterval = 30
    private static let deadPassErrorCodes: Set<String> = [
        "PASS_INVALID",
        "PASS_EXPIRED",
        "DEVICE_UNKNOWN",
        "AUTH_FAILED",
        "ATTESTATION_REQUIRED",
    ]
    private static let fatalSwapErrorCodes: Set<String> = [
        "APP_PAUSED",
        "BLOCKED",
        "ORIGIN_NOT_ALLOWED",
        "ACCOUNT_INACTIVE",
    ]
    private static let allowedMethods: Set<String> = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]
    private static let forbiddenHeaders: Set<String> = [
        "authorization",
        "x-apiclay-app-id",
        "host",
        "content-length",
        "connection",
        "transfer-encoding",
    ]

    public enum SDKError: Error, LocalizedError, Equatable, Sendable {
        case notConfigured
        case invalidConfiguration(String)
        case invalidRoute(String)
        case bodyTooLarge(limit: Int)
        case insufficientBalance
        case rateLimitReached(retryAfter: Int)
        case attestationRequired(String)
        case attestationFailed(String)
        case requestTimeout
        case networkError(String)
        case apiError(code: String, message: String, status: Int, retryAfter: Int = 0)

        public var errorDescription: String? {
            switch self {
            case .notConfigured:
                return "ApiClay SDK is not configured. Call ApiClay.start(appId:) first."
            case .invalidConfiguration(let msg):
                return msg
            case .invalidRoute(let msg):
                return msg
            case .bodyTooLarge(let limit):
                return "Request body exceeds \(limit) byte limit"
            case .insufficientBalance:
                return "Service temporarily unavailable"
            case .rateLimitReached(let retryAfter):
                return retryAfter > 0 ? "Rate limit reached; retry after \(retryAfter)s" : "Rate limit reached"
            case .attestationRequired(let msg):
                return msg
            case .attestationFailed(let msg):
                return msg
            case .requestTimeout:
                return "Request timed out"
            case .networkError(let msg):
                return msg
            case .apiError(_, let message, _, _):
                return message
            }
        }
    }

    private var appId: String = ""
    private var baseURL: String = ApiClay.defaultBaseURL
    private var appVersion: String = ""
    private var configError: SDKError?
    private var timeoutSeconds: TimeInterval = 30
    private var maxRetries: Int = 1
    private var attestationMode: AttestationMode = .auto
    private var passStore: ApiClayPassStore
    private var attestationProvider: ApiClayAttestationProvider?
    private let session: URLSession
    private let clock: @Sendable () -> TimeInterval
    private let randomUnit: @Sendable () -> Double

    private var memPass: PassRecord?
    private var perSecondLimit: Int = 2
    private var serverClockOffsetSec: TimeInterval = 0
    private var swapFailureCount: Int = 0
    private var swapNextRetryAt: TimeInterval = 0
    private var nextSlotAt: TimeInterval = 0
    private var inFlightAuthTask: Task<PassRecord, Error>?

    public init(
        session: URLSession? = nil,
        passStore: ApiClayPassStore? = nil,
        attestationProvider: ApiClayAttestationProvider? = nil,
        clock: @escaping @Sendable () -> TimeInterval = { Date().timeIntervalSince1970 },
        randomUnit: @escaping @Sendable () -> Double = { Double.random(in: 0..<1) }
    ) {
        if let customSession = session {
            self.session = customSession
        } else {
            let cfg = URLSessionConfiguration.ephemeral
            cfg.urlCache = nil
            cfg.httpCookieStorage = nil
            cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
            cfg.timeoutIntervalForRequest = 30
            cfg.timeoutIntervalForResource = 60
            self.session = URLSession(configuration: cfg)
        }
        let resolvedStore: ApiClayPassStore
        if let customStore = passStore {
            resolvedStore = customStore
        } else {
            #if canImport(Security)
            resolvedStore = KeychainPassStore()
            #else
            resolvedStore = InMemoryPassStore()
            #endif
        }
        self.passStore = resolvedStore
        if let customProvider = attestationProvider {
            self.attestationProvider = customProvider
        } else {
            #if canImport(DeviceCheck) && canImport(CryptoKit)
            self.attestationProvider = AppleAppAttestProvider(store: resolvedStore)
            #else
            self.attestationProvider = nil
            #endif
        }
        self.clock = clock
        self.randomUnit = randomUnit
    }

    // Backwards-compatible static API matching dashboard snippets (non-throwing `await ApiClay.start(...)`;
    // invalid configuration surfaces deterministically as `SDKError.invalidConfiguration` on `call(...)`,
    // or use `startOrThrow(...)` / `instance.configure(...)` for eager throwing validation).
    public static func start(
        appId: String,
        baseURL: String = defaultBaseURL,
        appVersion: String = "",
        timeoutSeconds: TimeInterval = 30,
        maxRetries: Int = 1,
        allowInsecureHTTP: Bool = false,
        passStore: ApiClayPassStore? = nil,
        attestationProvider: ApiClayAttestationProvider? = nil,
        attestationMode: AttestationMode = .auto
    ) async {
        await shared.configureDeferred(
            appId: appId,
            baseURL: baseURL,
            appVersion: appVersion,
            timeoutSeconds: timeoutSeconds,
            maxRetries: maxRetries,
            allowInsecureHTTP: allowInsecureHTTP,
            passStore: passStore,
            attestationProvider: attestationProvider,
            attestationMode: attestationMode
        )
    }

    public static func startOrThrow(
        appId: String,
        baseURL: String = defaultBaseURL,
        appVersion: String = "",
        timeoutSeconds: TimeInterval = 30,
        maxRetries: Int = 1,
        allowInsecureHTTP: Bool = false,
        passStore: ApiClayPassStore? = nil,
        attestationProvider: ApiClayAttestationProvider? = nil,
        attestationMode: AttestationMode = .auto
    ) async throws {
        try await shared.configure(
            appId: appId,
            baseURL: baseURL,
            appVersion: appVersion,
            timeoutSeconds: timeoutSeconds,
            maxRetries: maxRetries,
            allowInsecureHTTP: allowInsecureHTTP,
            passStore: passStore,
            attestationProvider: attestationProvider,
            attestationMode: attestationMode
        )
    }

    public static func call(
        _ route: String,
        params: [String: String] = [:],
        method: String = "GET",
        headers: [String: String] = [:],
        body: Data? = nil,
        requestId: String? = nil,
        timeoutSeconds: TimeInterval? = nil
    ) async throws -> Data {
        try await shared.performCall(
            route: route,
            params: params,
            method: method,
            headers: headers,
            body: body,
            requestId: requestId,
            timeoutSeconds: timeoutSeconds
        )
    }

    public func configure(
        appId: String,
        baseURL: String = ApiClay.defaultBaseURL,
        appVersion: String = "",
        timeoutSeconds: TimeInterval = 30,
        maxRetries: Int = 1,
        allowInsecureHTTP: Bool = false,
        passStore: ApiClayPassStore? = nil,
        attestationProvider: ApiClayAttestationProvider? = nil,
        attestationMode: AttestationMode = .auto
    ) throws {
        let cleanAppId = try Self.validateAppId(appId)
        let cleanBase = try Self.validateBaseURL(baseURL, allowInsecureHTTP: allowInsecureHTTP)
        let cleanVer = try Self.validateAppVersion(appVersion)
        guard timeoutSeconds > 0 && timeoutSeconds.isFinite else {
            throw SDKError.invalidConfiguration("timeoutSeconds must be positive")
        }
        guard (0...5).contains(maxRetries) else {
            throw SDKError.invalidConfiguration("maxRetries must be between 0 and 5")
        }

        let identityChanged = self.appId != cleanAppId || self.baseURL != cleanBase
        self.configError = nil
        self.appId = cleanAppId
        self.baseURL = cleanBase
        self.appVersion = cleanVer
        self.timeoutSeconds = timeoutSeconds
        self.maxRetries = maxRetries
        self.attestationMode = attestationMode
        if let customStore = passStore {
            self.passStore = customStore
        }
        if let customProvider = attestationProvider {
            self.attestationProvider = customProvider
        }
        if identityChanged {
            self.memPass = nil
            self.inFlightAuthTask?.cancel()
            self.inFlightAuthTask = nil
            self.perSecondLimit = 2
            self.serverClockOffsetSec = 0
            self.swapFailureCount = 0
            self.swapNextRetryAt = 0
            self.nextSlotAt = 0
        }
    }

    private func configureDeferred(
        appId: String,
        baseURL: String,
        appVersion: String,
        timeoutSeconds: TimeInterval,
        maxRetries: Int,
        allowInsecureHTTP: Bool,
        passStore: ApiClayPassStore?,
        attestationProvider: ApiClayAttestationProvider?,
        attestationMode: AttestationMode
    ) {
        do {
            try configure(
                appId: appId,
                baseURL: baseURL,
                appVersion: appVersion,
                timeoutSeconds: timeoutSeconds,
                maxRetries: maxRetries,
                allowInsecureHTTP: allowInsecureHTTP,
                passStore: passStore,
                attestationProvider: attestationProvider,
                attestationMode: attestationMode
            )
        } catch let err as SDKError {
            self.appId = ""
            self.memPass = nil
            self.configError = err
        } catch {
            self.appId = ""
            self.memPass = nil
            self.configError = .invalidConfiguration(error.localizedDescription)
        }
    }

    private func storageKey() -> String {
        "apiclay_pass_v1:\(appId)@\(baseURL)"
    }

    private func nowServerSec() -> TimeInterval {
        clock() + serverClockOffsetSec
    }

    private func updateClockOffset(from response: HTTPURLResponse) {
        guard let rawDate = response.value(forHTTPHeaderField: "Date"),
              let serverDate = Self.parseHTTPDate(rawDate) else {
            return
        }
        serverClockOffsetSec = serverDate.timeIntervalSince1970 - clock()
    }

    private func loadCachedPass() -> PassRecord? {
        if let mem = memPass { return mem }
        if let stored = passStore.load(key: storageKey()) {
            memPass = stored
            perSecondLimit = max(1, stored.perSecondLimit)
            return stored
        }
        return nil
    }

    private func saveCachedPass(_ record: PassRecord) {
        memPass = record
        swapFailureCount = 0
        swapNextRetryAt = 0
        perSecondLimit = max(1, record.perSecondLimit)
        passStore.save(key: storageKey(), record: record)
    }

    private func clearCachedPass() {
        memPass = nil
        swapFailureCount = 0
        swapNextRetryAt = 0
        passStore.clear(key: storageKey())
    }

    private func recordSwapBackoff(retryAfterSec: Int) {
        swapFailureCount += 1
        let serverWait = Double(max(0, retryAfterSec))
        let baseSec = max(Self.swapBackoffBaseSec, serverWait)
        let shift = min(swapFailureCount - 1, 10)
        let backoffSec = max(serverWait, min(Self.swapBackoffMaxSec, baseSec * pow(2.0, Double(shift))))
        let jitterCap = min(Self.swapBackoffJitterCapSec, backoffSec * 0.25)
        let jitter = jitterCap > 0 ? max(0.0, min(1.0, randomUnit())) * jitterCap : 0.0
        let nextRetry = clock() + backoffSec + jitter
        if nextRetry > swapNextRetryAt {
            swapNextRetryAt = nextRetry
        }
    }

    private func isSwapDeferred() -> Bool {
        clock() < swapNextRetryAt
    }

    private struct SwapOutcome: Sendable {
        let record: PassRecord?
        let requireAttestation: Bool
    }

    private func ensurePass(forceRegister: Bool = false, requireAttestation: Bool = false) async throws -> PassRecord {
        if let err = configError { throw err }
        guard !appId.isEmpty else { throw SDKError.notConfigured }

        if !forceRegister && !requireAttestation, let cached = loadCachedPass() {
            let now = nowServerSec()
            if cached.expiresAt - now > Self.swapBeforeExpirySec || (cached.expiresAt > now && isSwapDeferred()) {
                return cached
            }
        }

        // Singleflight across actor reentrancy suspensions.
        if let pending = inFlightAuthTask {
            let record = try await pending.value
            if !forceRegister && (!requireAttestation || record.attested) {
                return record
            }
        }

        let task = Task<PassRecord, Error> { [self] in
            var needAttestation = requireAttestation
            if !forceRegister, let stored = self.loadCachedPass() {
                let now = self.nowServerSec()
                let attOk = !needAttestation || stored.attested
                if attOk && stored.expiresAt - now > Self.swapBeforeExpirySec {
                    return stored
                }
                if attOk && stored.expiresAt > now {
                    if self.isSwapDeferred() {
                        return stored
                    }
                    let outcome = try await self.swapPass(stored)
                    if let record = outcome.record {
                        return record
                    }
                    if outcome.requireAttestation {
                        needAttestation = true
                    }
                }
            }
            return try await self.registerDevice(requireAttestation: needAttestation)
        }
        inFlightAuthTask = task
        defer {
            if inFlightAuthTask == task {
                inFlightAuthTask = nil
            }
        }
        return try await task.value
    }

    private func executeRequest(_ req: URLRequest) async throws -> (Data, HTTPURLResponse) {
        do {
            let (data, resp) = try await session.data(for: req)
            guard let httpResp = resp as? HTTPURLResponse else {
                throw SDKError.networkError("Invalid HTTP response")
            }
            updateClockOffset(from: httpResp)
            return (data, httpResp)
        } catch let err as SDKError {
            throw err
        } catch let urlErr as URLError where urlErr.code == .timedOut {
            throw SDKError.requestTimeout
        } catch {
            throw SDKError.networkError(error.localizedDescription)
        }
    }

    private func fetchNonce() async throws -> String {
        guard let url = URL(string: "\(baseURL)/v1/client-apps/nonce") else {
            throw SDKError.invalidConfiguration("Malformed nonce endpoint URL")
        }
        var req = URLRequest(url: url, timeoutInterval: timeoutSeconds)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue(appId, forHTTPHeaderField: "X-ApiClay-App-Id")
        req.httpBody = try JSONSerialization.data(withJSONObject: ["app_id": appId])

        let (data, httpResp) = try await executeRequest(req)
        let json = Self.parseJSONObject(data)
        guard (200..<300).contains(httpResp.statusCode) else {
            throw Self.buildAPIError(status: httpResp.statusCode, headers: httpResp, json: json, defaultCode: "AUTH_FAILED", defaultMessage: "Failed to issue nonce", now: clock())
        }
        guard let nonce = json["nonce"] as? String, !nonce.isEmpty else {
            throw SDKError.apiError(code: "AUTH_FAILED", message: "Server returned invalid nonce", status: 502)
        }
        return nonce
    }

    private func attemptRegister(useAttest: Bool) async throws -> PassRecord {
        guard let url = URL(string: "\(baseURL)/v1/client-apps/device") else {
            throw SDKError.invalidConfiguration("Malformed registration endpoint URL")
        }
        var bodyObj: [String: Any] = ["app_id": appId]
        if useAttest, let provider = attestationProvider {
            let nonce = try await fetchNonce()
            let att = try await provider.attestRegistration(nonce: nonce, appId: appId)
            bodyObj["nonce"] = nonce
            bodyObj["attestation"] = att
        }
        var req = URLRequest(url: url, timeoutInterval: timeoutSeconds)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue(appId, forHTTPHeaderField: "X-ApiClay-App-Id")
        req.httpBody = try JSONSerialization.data(withJSONObject: bodyObj)

        let (data, httpResp) = try await executeRequest(req)
        let json = Self.parseJSONObject(data)
        guard (200..<300).contains(httpResp.statusCode) else {
            throw Self.buildAPIError(status: httpResp.statusCode, headers: httpResp, json: json, defaultCode: "AUTH_FAILED", defaultMessage: "Failed to register device", now: clock())
        }
        guard let newPass = json["pass"] as? String, !newPass.isEmpty else {
            throw SDKError.apiError(code: "AUTH_FAILED", message: "Server returned invalid device pass", status: 502)
        }
        let expiresAt = (json["expires_at"] as? TimeInterval).flatMap { $0 > 0 ? $0 : nil }
            ?? (nowServerSec() + Self.fallbackPassTTLSec)
        let limit = max(1, (json["per_second_limit"] as? Int) ?? 2)
        let deviceId = (json["device_id"] as? String) ?? ""
        let record = PassRecord(
            pass: newPass,
            deviceId: deviceId,
            expiresAt: expiresAt,
            perSecondLimit: limit,
            attested: useAttest
        )
        saveCachedPass(record)
        return record
    }

    private func registerDevice(requireAttestation: Bool) async throws -> PassRecord {
        let providerAvailable = attestationProvider?.isSupported == true
        let wantAttest = attestationMode == .required
            || requireAttestation
            || (attestationMode == .auto && providerAvailable)

        if wantAttest && !providerAvailable {
            throw SDKError.attestationRequired("Phone check is enabled, but Apple App Attest is unavailable on this device")
        }

        do {
            return try await attemptRegister(useAttest: wantAttest)
        } catch let err as SDKError {
            if case .attestationFailed = err, let provider = attestationProvider, provider.isSupported {
                if !wantAttest && attestationMode != .off {
                    return try await attemptRegister(useAttest: true)
                }
                if wantAttest {
                    await provider.resetKey(appId: appId)
                    return try await attemptRegister(useAttest: true)
                }
            }
            if case .attestationRequired = err, !wantAttest, attestationMode != .off, attestationProvider?.isSupported == true {
                return try await attemptRegister(useAttest: true)
            }
            throw err
        }
    }

    private func swapPass(_ current: PassRecord) async throws -> SwapOutcome {
        guard let url = URL(string: "\(baseURL)/v1/client-apps/swap") else {
            throw SDKError.invalidConfiguration("Malformed swap endpoint URL")
        }
        var bodyObj: [String: Any] = [:]
        let useAttest = current.attested && attestationProvider?.isSupported == true

        let data: Data
        let httpResp: HTTPURLResponse
        do {
            if useAttest, let provider = attestationProvider {
                let nonce = try await fetchNonce()
                let att = try await provider.attestSwap(nonce: nonce, appId: appId, deviceId: current.deviceId)
                bodyObj["nonce"] = nonce
                bodyObj["attestation"] = att
            }
            var req = URLRequest(url: url, timeoutInterval: timeoutSeconds)
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.setValue("Bearer \(current.pass)", forHTTPHeaderField: "Authorization")
            req.setValue(appId, forHTTPHeaderField: "X-ApiClay-App-Id")
            req.httpBody = try JSONSerialization.data(withJSONObject: bodyObj)
            (data, httpResp) = try await executeRequest(req)
        } catch is CancellationError {
            throw CancellationError()
        } catch let err as SDKError {
            switch err {
            case .invalidConfiguration:
                throw err
            case .apiError(let code, _, let status, _) where Self.isFatalSwapError(status: status, code: code):
                throw err
            case .rateLimitReached(let retryAfter):
                recordSwapBackoff(retryAfterSec: retryAfter)
                return SwapOutcome(record: current, requireAttestation: false)
            case .apiError(_, _, _, let retryAfter):
                recordSwapBackoff(retryAfterSec: retryAfter)
                return SwapOutcome(record: current, requireAttestation: false)
            default:
                recordSwapBackoff(retryAfterSec: 0)
                return SwapOutcome(record: current, requireAttestation: false)
            }
        } catch {
            recordSwapBackoff(retryAfterSec: 0)
            return SwapOutcome(record: current, requireAttestation: false)
        }

        let json = Self.parseJSONObject(data)
        guard (200..<300).contains(httpResp.statusCode) else {
            let code = (json["code"] as? String) ?? ""
            if Self.isFatalSwapError(status: httpResp.statusCode, code: code) {
                throw Self.buildAPIError(status: httpResp.statusCode, headers: httpResp, json: json, defaultCode: code, defaultMessage: "Client App access denied", now: clock())
            }
            if Self.isDeadPassResponse(status: httpResp.statusCode, code: code) {
                clearCachedPass()
                return SwapOutcome(record: nil, requireAttestation: code == "ATTESTATION_REQUIRED")
            }
            let retryAfter = max(
                Self.parseRetryAfter(httpResp.value(forHTTPHeaderField: "Retry-After"), now: clock()),
                Self.parseBodyRetryAfter(json)
            )
            recordSwapBackoff(retryAfterSec: retryAfter)
            return SwapOutcome(record: current, requireAttestation: false)
        }
        guard let newPass = json["pass"] as? String, !newPass.isEmpty else {
            recordSwapBackoff(retryAfterSec: Self.parseBodyRetryAfter(json))
            return SwapOutcome(record: current, requireAttestation: false)
        }
        let expiresAt = (json["expires_at"] as? TimeInterval).flatMap { $0 > 0 ? $0 : nil }
            ?? (nowServerSec() + Self.fallbackPassTTLSec)
        let limit = max(1, (json["per_second_limit"] as? Int) ?? perSecondLimit)
        let deviceId = (json["device_id"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? current.deviceId
        let record = PassRecord(
            pass: newPass,
            deviceId: deviceId,
            expiresAt: expiresAt,
            perSecondLimit: limit,
            attested: useAttest || current.attested
        )
        saveCachedPass(record)
        return SwapOutcome(record: record, requireAttestation: false)
    }

    private func acquireSlot(cost: Int = 1) async throws {
        let units = Double(max(1, cost))
        let interval = units / Double(max(1, perSecondLimit))
        let now = clock()
        let wait = max(0, nextSlotAt - now)
        nextSlotAt = max(now, nextSlotAt) + interval
        if wait > 0 {
            try await Task.sleep(nanoseconds: UInt64(wait * 1_000_000_000))
        }
    }

    public func performCall(
        route: String,
        params: [String: String] = [:],
        method: String = "GET",
        headers: [String: String] = [:],
        body: Data? = nil,
        requestId: String? = nil,
        timeoutSeconds: TimeInterval? = nil
    ) async throws -> Data {
        let cleanRoute = try Self.validateRoute(route)
        let cleanMethod = try Self.validateMethod(method)
        var cleanHeaders = try Self.validateCustomHeaders(headers)
        if let reqId = requestId?.trimmingCharacters(in: .whitespacesAndNewlines), !reqId.isEmpty {
            guard Self.isValidRequestId(reqId) else {
                throw SDKError.invalidConfiguration("Invalid X-Request-ID format")
            }
            cleanHeaders["X-Request-ID"] = reqId
        }

        guard var comps = URLComponents(string: "\(baseURL)/v1/api/\(cleanRoute)") else {
            throw SDKError.invalidRoute("Could not construct URL for route \"\(cleanRoute)\"")
        }

        let payloadData: Data?
        if cleanMethod == "GET" || cleanMethod == "HEAD" {
            if !params.isEmpty {
                comps.queryItems = params.keys.sorted().map { URLQueryItem(name: $0, value: params[$0]) }
            }
            payloadData = nil
        } else if let explicitBody = body {
            payloadData = explicitBody
        } else if cleanMethod == "DELETE" && params.isEmpty {
            payloadData = nil
        } else {
            payloadData = try JSONSerialization.data(withJSONObject: params)
        }

        if let dataToSend = payloadData {
            if dataToSend.count > Self.maxBodyBytes {
                throw SDKError.bodyTooLarge(limit: Self.maxBodyBytes)
            }
            if !cleanHeaders.keys.contains(where: { $0.lowercased() == "content-type" }) {
                cleanHeaders["Content-Type"] = "application/json"
            }
        }

        guard let finalURL = comps.url else {
            throw SDKError.invalidRoute("Could not encode URL for route \"\(cleanRoute)\"")
        }

        let reqTimeout = timeoutSeconds ?? self.timeoutSeconds
        let currentAppVersion = self.appVersion
        let isIdempotent = cleanMethod == "GET" || cleanMethod == "HEAD"
        let allowedRetries = isIdempotent ? maxRetries : 0

        var attempt = 0
        while true {
            var passRecord = try await ensurePass()
            try await acquireSlot(cost: 1)

            func buildReq(token: String) -> URLRequest {
                var req = URLRequest(url: finalURL, timeoutInterval: reqTimeout)
                req.httpMethod = cleanMethod
                for (k, v) in cleanHeaders {
                    req.setValue(v, forHTTPHeaderField: k)
                }
                req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
                if !currentAppVersion.isEmpty {
                    req.setValue(currentAppVersion, forHTTPHeaderField: "X-ApiClay-App-Version")
                }
                req.httpBody = payloadData
                return req
            }

            var data: Data
            var httpResp: HTTPURLResponse
            do {
                (data, httpResp) = try await executeRequest(buildReq(token: passRecord.pass))
            } catch let err as SDKError {
                if attempt < allowedRetries && (err == .requestTimeout || { if case .networkError = err { return true }; return false }()) {
                    attempt += 1
                    let jitterMs = UInt64(100 * attempt + Int.random(in: 0...150))
                    try await Task.sleep(nanoseconds: jitterMs * 1_000_000)
                    continue
                }
                throw err
            }

            if (200..<300).contains(httpResp.statusCode) {
                return data
            }

            var json = Self.parseJSONObject(data)
            let errCode = (json["code"] as? String) ?? ""
            if Self.isDeadPassResponse(status: httpResp.statusCode, code: errCode) {
                clearCachedPass()
                passRecord = try await ensurePass(
                    forceRegister: true,
                    requireAttestation: errCode == "ATTESTATION_REQUIRED"
                )
                (data, httpResp) = try await executeRequest(buildReq(token: passRecord.pass))
                if (200..<300).contains(httpResp.statusCode) {
                    return data
                }
                json = Self.parseJSONObject(data)
            }

            let retryAfter = Self.parseRetryAfter(httpResp.value(forHTTPHeaderField: "Retry-After"), now: clock())
            if attempt < allowedRetries && httpResp.statusCode == 503 {
                attempt += 1
                let waitNs: UInt64 = (1...5).contains(retryAfter)
                    ? UInt64(retryAfter) * 1_000_000_000
                    : UInt64(150 * attempt + Int.random(in: 0...150)) * 1_000_000
                try await Task.sleep(nanoseconds: waitNs)
                continue
            }

            throw Self.buildAPIError(status: httpResp.statusCode, headers: httpResp, json: json, defaultCode: "API_ERROR", defaultMessage: "HTTP \(httpResp.statusCode)", now: clock())
        }
    }

    // MARK: - Validation & Parsing Helpers

    public static func validateAppId(_ raw: String) throws -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.range(of: "^app_[A-Za-z0-9_-]{1,60}$", options: .regularExpression) != nil else {
            throw SDKError.invalidConfiguration("ApiClay.start requires a valid public appId matching ^app_[A-Za-z0-9_-]{1,60}$")
        }
        return trimmed
    }

    public static func validateBaseURL(_ raw: String, allowInsecureHTTP: Bool = false) throws -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let comps = URLComponents(string: trimmed),
              let scheme = comps.scheme?.lowercased(),
              let host = comps.host, !host.isEmpty else {
            throw SDKError.invalidConfiguration("Invalid ApiClay baseURL: \"\(trimmed)\"")
        }
        guard scheme == "https" || (allowInsecureHTTP && scheme == "http") else {
            throw SDKError.invalidConfiguration("ApiClay baseURL must use https:// (got \"\(scheme)\")")
        }
        guard comps.user == nil && comps.password == nil else {
            throw SDKError.invalidConfiguration("ApiClay baseURL must not include credentials")
        }
        guard comps.query == nil && comps.fragment == nil else {
            throw SDKError.invalidConfiguration("ApiClay baseURL must not include query or fragment")
        }
        return trimmed.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
    }

    public static func validateAppVersion(_ raw: String) throws -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { return "" }
        guard Self.isSafeHeaderValue(trimmed) else {
            throw SDKError.invalidConfiguration("ApiClay appVersion contains invalid header characters")
        }
        return String(trimmed.prefix(64))
    }

    public static func validateRoute(_ raw: String) throws -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard !trimmed.isEmpty else {
            throw SDKError.invalidRoute("ApiClay.call requires a non-empty route")
        }
        for scalar in trimmed.unicodeScalars {
            if scalar.value <= 0x20 || scalar.value == 0x7F {
                throw SDKError.invalidRoute("ApiClay route must not contain whitespace or control characters")
            }
        }
        if trimmed.contains("?") || trimmed.contains("#") || trimmed.contains("\\") || trimmed.contains("//") {
            throw SDKError.invalidRoute("ApiClay route must not contain '?', '#', '\\', or '//'")
        }
        if trimmed.range(of: "%(?:2e|2f|5c|25|00|3f|23|3b)", options: [.regularExpression, .caseInsensitive]) != nil {
            throw SDKError.invalidRoute("ApiClay route contains disallowed percent-encoded traversal sequences")
        }
        for seg in trimmed.split(separator: "/", omittingEmptySubsequences: false) {
            if seg.isEmpty || seg == "." || seg == ".." {
                throw SDKError.invalidRoute("ApiClay route must not contain '.' or '..' segments")
            }
        }
        return trimmed
    }

    public static func validateMethod(_ raw: String) throws -> String {
        let m = raw.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        guard allowedMethods.contains(m) else {
            throw SDKError.invalidConfiguration("Unsupported HTTP method \"\(m)\"")
        }
        return m
    }

    public static func validateCustomHeaders(_ raw: [String: String]) throws -> [String: String] {
        var out: [String: String] = [:]
        for (k, v) in raw {
            let name = k.trimmingCharacters(in: .whitespacesAndNewlines)
            guard name.range(of: "^[!#$%&'*+\\-.^_`|~0-9A-Za-z]+$", options: .regularExpression) != nil else {
                throw SDKError.invalidConfiguration("Invalid HTTP header name \"\(name)\"")
            }
            guard !forbiddenHeaders.contains(name.lowercased()) else {
                throw SDKError.invalidConfiguration("Header \"\(name)\" cannot be overridden")
            }
            guard isSafeHeaderValue(v) else {
                throw SDKError.invalidConfiguration("Invalid characters in HTTP header \"\(name)\"")
            }
            out[name] = v
        }
        return out
    }

    private static func isSafeHeaderValue(_ s: String) -> Bool {
        for scalar in s.unicodeScalars {
            let v = scalar.value
            if !( (v >= 0x20 && v <= 0x7E) || (v >= 0xA0 && v <= 0xFF) ) {
                return false
            }
        }
        return true
    }

    private static func isValidRequestId(_ s: String) -> Bool {
        s.range(of: "^[A-Za-z0-9._-]{1,128}$", options: .regularExpression) != nil
    }

    public static func parseRetryAfter(_ raw: String?, now: TimeInterval = Date().timeIntervalSince1970) -> Int {
        guard let s = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !s.isEmpty else { return 0 }
        if let n = Double(s), n.isFinite {
            return n > 0 ? Int(ceil(n)) : 0
        }
        if let dt = parseHTTPDate(s) {
            let delta = Int(ceil(dt.timeIntervalSince1970 - now))
            return max(0, delta)
        }
        return 0
    }

    private static func parseHTTPDate(_ raw: String) -> Date? {
        let formats = [
            "EEE, dd MMM yyyy HH:mm:ss zzz",
            "EEEE, dd-MMM-yy HH:mm:ss zzz",
            "EEE MMM d HH:mm:ss yyyy",
        ]
        for fmt in formats {
            let df = DateFormatter()
            df.locale = Locale(identifier: "en_US_POSIX")
            df.timeZone = TimeZone(secondsFromGMT: 0)
            df.dateFormat = fmt
            if let dt = df.date(from: raw) {
                return dt
            }
        }
        return nil
    }

    private static func parseJSONObject(_ data: Data) -> [String: Any] {
        guard !data.isEmpty,
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return [:]
        }
        return obj
    }

    private static func isDeadPassResponse(status: Int, code: String) -> Bool {
        (status == 401 || status == 403) && deadPassErrorCodes.contains(code)
    }

    private static func isFatalSwapError(status: Int, code: String) -> Bool {
        status == 403 && fatalSwapErrorCodes.contains(code)
    }

    private static func parseBodyRetryAfter(_ json: [String: Any]) -> Int {
        if let n = json["retry_after"] as? Int, n > 0 { return n }
        if let d = json["retry_after"] as? Double, d.isFinite, d > 0 { return Int(ceil(d)) }
        if let num = json["retry_after"] as? NSNumber {
            let d = num.doubleValue
            if d.isFinite && d > 0 { return Int(ceil(d)) }
        }
        return 0
    }

    private static func buildAPIError(
        status: Int,
        headers: HTTPURLResponse,
        json: [String: Any],
        defaultCode: String,
        defaultMessage: String,
        now: TimeInterval = Date().timeIntervalSince1970
    ) -> SDKError {
        let retryAfter = max(
            parseRetryAfter(headers.value(forHTTPHeaderField: "Retry-After"), now: now),
            parseBodyRetryAfter(json)
        )
        let code = (json["code"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        let msg = (json["message"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        if status == 402 || code == "INSUFFICIENT_BALANCE" {
            return .insufficientBalance
        }
        if status == 429 {
            return .rateLimitReached(retryAfter: retryAfter)
        }
        if status == 403 && code == "ATTESTATION_REQUIRED" {
            return .attestationRequired(msg ?? "Phone check is enabled; re-register with fresh attestation")
        }
        if status == 403 && code == "ATTESTATION_FAILED" {
            return .attestationFailed(msg ?? "Phone attestation failed")
        }
        return .apiError(code: code ?? defaultCode, message: msg ?? defaultMessage, status: status, retryAfter: retryAfter)
    }
}
