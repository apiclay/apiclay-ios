import Foundation
import XCTest
@testable import ApiClay

final class MockURLProtocol: URLProtocol {
    static var handler: ((URLRequest) throws -> (HTTPURLResponse, Data))?

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let handler = Self.handler else {
            client?.urlProtocol(self, didFailWithError: URLError(.badURL))
            return
        }
        do {
            let (resp, data) = try handler(request)
            client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    override func stopLoading() {}
}

final class FakeAttestationProvider: ApiClayAttestationProvider, @unchecked Sendable {
    let isSupported: Bool = true
    var regCount = 0
    var swapCount = 0

    func attestRegistration(nonce: String, appId: String) async throws -> [String: String] {
        regCount += 1
        return ["key_id": "a2V5", "attestation_object": "YXR0X29ial8=\(nonce)"]
    }

    func attestSwap(nonce: String, appId: String, deviceId: String) async throws -> [String: String] {
        swapCount += 1
        return ["assertion": "YXNzZXJ0X3ZhbA=="]
    }

    func resetKey(appId: String) async {}
}

final class ApiClayTests: XCTestCase {
    private func makeSession() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [MockURLProtocol.self]
        return URLSession(configuration: cfg)
    }

    func testValidationRejectsUnsafeInputsWithoutForceUnwrapCrash() throws {
        XCTAssertThrowsError(try ApiClay.validateAppId("bad_1"))
        XCTAssertThrowsError(try ApiClay.validateBaseURL("http://api.apiclay.com"))
        XCTAssertThrowsError(try ApiClay.validateBaseURL("https://user:pass@api.apiclay.com"))
        XCTAssertThrowsError(try ApiClay.validateRoute("../v1/client-apps/swap"))
        XCTAssertThrowsError(try ApiClay.validateRoute("vendor/has space"))
        XCTAssertThrowsError(try ApiClay.validateRoute("vendor/a?b=1"))
        XCTAssertEqual(try ApiClay.validateRoute("/vendor/items/"), "vendor/items")
        XCTAssertEqual(ApiClay.parseRetryAfter("30"), 30)
        XCTAssertEqual(ApiClay.parseRetryAfter("not-valid"), 0)
    }

    func testSingleflightAttestedRegisterSwapAndRecovery() async throws {
        let now: TimeInterval = 1_800_000_000
        let store = InMemoryPassStore()
        let attest = FakeAttestationProvider()
        let lock = NSLock()
        var deviceCalls = 0
        var swapCalls = 0

        MockURLProtocol.handler = { req in
            let url = req.url!.absoluteString
            if url.hasSuffix("/v1/client-apps/nonce") {
                return (
                    HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!,
                    Data(#"{"nonce":"n_ios_1","expires_in":300}"#.utf8)
                )
            }
            if url.hasSuffix("/v1/client-apps/device") {
                lock.lock()
                deviceCalls += 1
                let n = deviceCalls
                lock.unlock()
                let exp = n == 1 ? now + 3600 : now + 7 * 86400
                return (
                    HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!,
                    Data("{\"pass\":\"ios_p_\(n)\",\"device_id\":\"dev_ios\",\"expires_at\":\(Int(exp)),\"per_second_limit\":50}".utf8)
                )
            }
            if url.hasSuffix("/v1/client-apps/swap") {
                lock.lock()
                swapCalls += 1
                lock.unlock()
                return (
                    HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!,
                    Data("{\"pass\":\"ios_swapped\",\"device_id\":\"dev_ios\",\"expires_at\":\(Int(now + 7 * 86400)),\"per_second_limit\":50}".utf8)
                )
            }
            if req.value(forHTTPHeaderField: "Authorization") == "Bearer ios_swapped" {
                return (
                    HTTPURLResponse(url: req.url!, statusCode: 403, httpVersion: nil, headerFields: nil)!,
                    Data(#"{"code":"AUTH_FAILED","message":"Key rotated"}"#.utf8)
                )
            }
            return (
                HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!,
                Data("{\"ok\":true}".utf8)
            )
        }

        let client = ApiClay(session: makeSession(), passStore: store, attestationProvider: attest, clock: { now })
        try await client.configure(appId: "app_ios_test_1", appVersion: "1.2.3")

        try await withThrowingTaskGroup(of: Data.self) { group in
            for i in 0..<4 {
                group.addTask { try await client.performCall(route: "vendor/items", params: ["i": "\(i)"]) }
            }
            for try await _ in group {}
        }
        XCTAssertEqual(deviceCalls, 1)
        XCTAssertEqual(attest.regCount, 1)

        // Next call triggers proactive swap -> 403 AUTH_FAILED -> re-register!
        _ = try await client.performCall(route: "vendor/items", method: "POST", body: Data("{\"a\":1}".utf8))
        XCTAssertEqual(swapCalls, 1)
        XCTAssertEqual(deviceCalls, 2)
    }

    func testSwapTransientFailuresKeepPassWithBackoffAndOnlyDeadPassOrExpiryReregisters() async throws {
        final class TestState: @unchecked Sendable {
            private let lock = NSLock()
            var now: TimeInterval = 1_800_000_000
            var deviceCalls = 0
            var swapCalls = 0
            var swapMode = "429"
            var lastAuth = ""
            func getNow() -> TimeInterval { lock.withLock { now } }
            func advance(_ sec: TimeInterval) { lock.withLock { now += sec } }
            func setMode(_ mode: String) { lock.withLock { swapMode = mode } }
            func snapshot() -> (deviceCalls: Int, swapCalls: Int, lastAuth: String) {
                lock.withLock { (deviceCalls, swapCalls, lastAuth) }
            }
            func nextDevice() -> Int { lock.withLock { deviceCalls += 1; return deviceCalls } }
            func nextSwapMode() -> String { lock.withLock { swapCalls += 1; return swapMode } }
            func setLastAuth(_ auth: String) { lock.withLock { lastAuth = auth } }
        }

        let state = TestState()
        let store = InMemoryPassStore()

        MockURLProtocol.handler = { req in
            let url = req.url!.absoluteString
            let now = state.getNow()
            if url.hasSuffix("/v1/client-apps/device") {
                let n = state.nextDevice()
                return (
                    HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!,
                    Data("{\"pass\":\"ios_keep_\(n)\",\"device_id\":\"dev_ios_\(n)\",\"expires_at\":\(Int(now + 12 * 3600)),\"per_second_limit\":50}".utf8)
                )
            }
            if url.hasSuffix("/v1/client-apps/swap") {
                switch state.nextSwapMode() {
                case "429":
                    return (
                        HTTPURLResponse(url: req.url!, statusCode: 429, httpVersion: nil, headerFields: ["Retry-After": "60"])!,
                        Data(#"{"code":"TRY_LATER","action":"keep_pass","keep_pass":true,"retry_after":60}"#.utf8)
                    )
                case "503":
                    return (
                        HTTPURLResponse(url: req.url!, statusCode: 503, httpVersion: nil, headerFields: ["Retry-After": "10"])!,
                        Data(#"{"code":"TRY_LATER","action":"keep_pass","keep_pass":true,"retry_after":10}"#.utf8)
                    )
                case "network":
                    throw URLError(.notConnectedToInternet)
                case "paused":
                    return (
                        HTTPURLResponse(url: req.url!, statusCode: 403, httpVersion: nil, headerFields: nil)!,
                        Data(#"{"code":"APP_PAUSED","message":"Paused"}"#.utf8)
                    )
                case "dead":
                    return (
                        HTTPURLResponse(url: req.url!, statusCode: 403, httpVersion: nil, headerFields: nil)!,
                        Data(#"{"code":"PASS_INVALID","message":"Invalid or expired pass"}"#.utf8)
                    )
                default:
                    return (
                        HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!,
                        Data("{\"pass\":\"ios_swapped_ok\",\"device_id\":\"dev_ios_1\",\"expires_at\":\(Int(now + 12 * 3600)),\"per_second_limit\":50}".utf8)
                    )
                }
            }
            state.setLastAuth(req.value(forHTTPHeaderField: "Authorization") ?? "")
            return (
                HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!,
                Data("{\"ok\":true}".utf8)
            )
        }

        let client = ApiClay(
            session: makeSession(),
            passStore: store,
            attestationProvider: nil,
            clock: { state.getNow() },
            randomUnit: { 0.0 }
        )
        try await client.configure(appId: "app_ios_swap_keep", attestationMode: .off)

        // Initial register -> pass valid for 12h (inside 24h swap window).
        _ = try await client.performCall(route: "vendor/items")
        XCTAssertEqual(state.snapshot().deviceCalls, 1)
        XCTAssertEqual(state.snapshot().lastAuth, "Bearer ios_keep_1")

        // 1. 429 TRY_LATER with Retry-After: 60 -> keeps ios_keep_1, zero /device calls.
        _ = try await client.performCall(route: "vendor/items")
        XCTAssertEqual(state.snapshot().swapCalls, 1)
        XCTAssertEqual(state.snapshot().deviceCalls, 1)
        XCTAssertEqual(state.snapshot().lastAuth, "Bearer ios_keep_1")

        // Inside 60s cooldown -> does not hit /swap.
        state.advance(59)
        _ = try await client.performCall(route: "vendor/items")
        XCTAssertEqual(state.snapshot().swapCalls, 1)

        // At 60s -> retries /swap -> 429 again -> backoff grows to 120s.
        state.advance(1)
        _ = try await client.performCall(route: "vendor/items")
        XCTAssertEqual(state.snapshot().swapCalls, 2)
        XCTAssertEqual(state.snapshot().deviceCalls, 1)

        state.advance(119)
        _ = try await client.performCall(route: "vendor/items")
        XCTAssertEqual(state.snapshot().swapCalls, 2)

        // At +120s -> 503 TRY_LATER -> keeps pass (failure #3 -> 10*4 = 40s backoff).
        state.setMode("503")
        state.advance(1)
        _ = try await client.performCall(route: "vendor/items")
        XCTAssertEqual(state.snapshot().swapCalls, 3)
        XCTAssertEqual(state.snapshot().deviceCalls, 1)

        // At +40s -> network error -> keeps pass (failure #4 -> 10*8 = 80s backoff).
        state.setMode("network")
        state.advance(40)
        _ = try await client.performCall(route: "vendor/items")
        XCTAssertEqual(state.snapshot().swapCalls, 4)
        XCTAssertEqual(state.snapshot().deviceCalls, 1)

        // At +80s -> swap recovers -> 200 OK with same device, zero re-registrations.
        state.setMode("ok")
        state.advance(80)
        _ = try await client.performCall(route: "vendor/items")
        XCTAssertEqual(state.snapshot().swapCalls, 5)
        XCTAssertEqual(state.snapshot().deviceCalls, 1)
        XCTAssertEqual(state.snapshot().lastAuth, "Bearer ios_swapped_ok")

        // 2. Fatal 403 APP_PAUSED throws without clearing pass or re-registering.
        state.setMode("paused")
        do {
            _ = try await client.performCall(route: "vendor/items")
            XCTFail("expected APP_PAUSED error")
        } catch let err as ApiClay.SDKError {
            guard case .apiError(let code, _, let status, _) = err else {
                XCTFail("unexpected error: \(err)")
                return
            }
            XCTAssertEqual(code, "APP_PAUSED")
            XCTAssertEqual(status, 403)
        }
        XCTAssertEqual(state.snapshot().deviceCalls, 1)

        // 3. Explicit 403 PASS_INVALID clears pass and re-registers.
        state.setMode("dead")
        _ = try await client.performCall(route: "vendor/items")
        XCTAssertEqual(state.snapshot().deviceCalls, 2)
        XCTAssertEqual(state.snapshot().lastAuth, "Bearer ios_keep_2")

        // 4. Real expiry past 12h re-registers even when /swap returns 503.
        state.setMode("503")
        _ = try await client.performCall(route: "vendor/items")
        XCTAssertEqual(state.snapshot().deviceCalls, 2)
        state.advance(13 * 3600)
        _ = try await client.performCall(route: "vendor/items")
        XCTAssertEqual(state.snapshot().deviceCalls, 3)
        XCTAssertEqual(state.snapshot().lastAuth, "Bearer ios_keep_3")
    }
}
