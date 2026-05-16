//
//  Authenticate.swift
//
//
//  Created by QAQ on 2023/10/4.
//

import AsyncHTTPClient
import Foundation

public enum Authenticator {
    private enum LoginResponse {
        case success(Account)
        case codeRequired
        case redirect(URL)
        case retry
        case failure(String)
    }

    public nonisolated static func authenticate(
        email: String,
        password: String,
        code: String = "",
        cookies: [Cookie] = []
    ) async throws -> Account {
        let deviceIdentifier = Configuration.deviceIdentifier

        let bagOutput = try await Bag.fetchBag()

        let client = HTTPClient(
            eventLoopGroupProvider: .singleton,
            configuration: .init(
                tlsConfiguration: Configuration.tlsConfiguration,
                redirectConfiguration: .disallow,
                timeout: .init(
                    connect: .seconds(Configuration.timeoutConnect),
                    read: .seconds(Configuration.timeoutRead)
                )
            ).then { $0.httpVersion = .http1Only }
        )
        defer { _ = client.shutdown() }

        var requestEndpoint: URL = try createInitialRequestEndpoint(baseURL: bagOutput.authEndpoint, deviceIdentifier: deviceIdentifier)
        var cookies: [Cookie] = cookies
        var storeFront = ""
        var pod: String?
        var attempt = 1
        var redirectAttempt = 0
        var lastError: Error?

        // Mirror ipatool's login loop: the request must carry the real attempt
        // counter starting at 1 and increment per try. The previous code hard
        // coded attempt=2 for the code-bearing request; Apple's WebObjects
        // auth action returned a non-plist body for that request, which
        // surfaced as a misleading "data couldn't be read" plist parse error
        // right after the user entered a valid 2FA code.
        while attempt <= 4, redirectAttempt <= 3 {
            let result: LoginResponse
            do {
                let request = try makeRequest(
                    endpoint: requestEndpoint,
                    email: email,
                    password: password,
                    code: code,
                    attempt: attempt,
                    cookies: cookies,
                    deviceIdentifier: deviceIdentifier
                )
                let response = try await client.execute(request: request).get()
                result = try parseResponse(
                    response,
                    email: email,
                    password: password,
                    code: code,
                    attempt: attempt,
                    cookies: &cookies,
                    storeFront: &storeFront,
                    pod: &pod
                )
            } catch {
                lastError = error
                attempt += 1
                continue
            }
            switch result {
            case let .success(account):
                return account
            case let .redirect(uRL):
                requestEndpoint = uRL
                redirectAttempt += 1
                continue
            case .codeRequired:
                try ensureFailed(Strings.authRequiresVerificationCode)
            case .retry:
                attempt += 1
                continue
            case let .failure(string):
                try ensureFailed("\(Strings.authFailed): \(string)")
            }
        }

        if let lastError { throw lastError }
        try ensureFailed(Strings.authFailedUnknown)
    }

    public nonisolated static func rotatePasswordToken(for account: inout Account) async throws {
        let newAccount = try await authenticate(
            email: account.email,
            password: account.password,
            code: "",
            cookies: account.cookie
        )
        account = newAccount
    }

    private nonisolated static func createInitialRequestEndpoint(
        baseURL: URL,
        deviceIdentifier: String
    ) throws -> URL {
        guard var comps = URLComponents(url: baseURL, resolvingAgainstBaseURL: true) else {
            try ensureFailed("\(Strings.invalidAuthEndpoint): \(baseURL)")
        }
        comps.queryItems = [
            URLQueryItem(name: "guid", value: deviceIdentifier),
        ]
        return try comps.url.get()
    }

    private nonisolated static func makeRequest(
        endpoint: URL,
        email: String,
        password: String,
        code: String,
        attempt: Int,
        cookies: [Cookie],
        deviceIdentifier: String
    ) throws -> HTTPClient.Request {
        let parameters: [String: String] = [
            "appleId": email,
            "attempt": "\(attempt)",
            "guid": deviceIdentifier,
            "password": "\(password)\(code)",
            "rmp": "0",
            "why": "signIn",
        ]
        let data = try PropertyListSerialization.data(
            fromPropertyList: parameters,
            format: .xml,
            options: 0
        )
        var headers: [(String, String)] = [
            ("User-Agent", Configuration.userAgent),
            ("Content-Type", "application/x-apple-plist"),
        ]
        for item in cookies.buildCookieHeader(endpoint) {
            headers.append(item)
        }
        APLogger.logRequest(method: "POST", url: endpoint.absoluteString, headers: headers)
        return try .init(
            url: endpoint.absoluteString,
            method: .POST,
            headers: .init(headers),
            body: .data(data)
        )
    }

    private nonisolated static func parseResponse(
        _ response: HTTPClient.Response,
        email: String,
        password: String,
        code: String,
        attempt: Int,
        cookies: inout [Cookie],
        storeFront: inout String,
        pod: inout String?
    ) throws -> LoginResponse {
        APLogger.logResponse(
            status: response.status.code,
            headers: response.headers.map { ($0.name, $0.value) },
            bodySize: response.body?.readableBytes
        )

        cookies.mergeCookies(response.cookies)

        let readStoreFrontValue = response
            .headers["x-set-apple-store-front"]
            .filter { !$0.isEmpty }
            .compactMap { $0.components(separatedBy: "-").first }
            .filter { !$0.isEmpty }
        assert(readStoreFrontValue.count <= 1)
        if let first = readStoreFrontValue.first {
            storeFront = first
        }

        if let podValue = response.headers.first(name: "pod"), !podValue.isEmpty {
            pod = podValue
            APLogger.info("auth: received pod value: \(podValue)")
        }

        if response.status == .found {
            guard let location = response.headers.first(name: "location"),
                  let url = URL(string: location)
            else {
                return .failure(Strings.failedToRetrieveRedirect)
            }
            return .redirect(url)
        }

        guard var body = response.body,
              let data = body.readData(length: body.readableBytes)
        else {
            return .failure("response body is empty (code: \(response.status.code))")
        }

        let listItem: Any
        do {
            listItem = try PropertyListSerialization.propertyList(
                from: data,
                options: [],
                format: nil
            )
        } catch {
            // Apple returned a non-plist body (HTML error page, throttling
            // notice, etc.). Surface the real HTTP status and a snippet
            // instead of an opaque "data couldn't be read" error.
            let snippet = String(data: data.prefix(512), encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines)
                ?? "<non-text body, \(data.count) bytes>"
            return .failure("unexpected response (HTTP \(response.status.code)): \(snippet)")
        }
        guard let dic = listItem as? [String: Any] else {
            return .failure(Strings.responseNotDictionary)
        }

        // ipatool retries once when the first attempt reports invalid
        // credentials (-5000); Apple sometimes returns this transiently.
        if let failureType = dic["failureType"] as? String, failureType == "-5000", attempt == 1 {
            return .retry
        }

        if let failureType = dic["failureType"] as? String,
           failureType.isEmpty,
           code.isEmpty,
           let customerMessage = dic["customerMessage"] as? String,
           customerMessage == "MZFinance.BadLogin.Configurator_message"
        {
            return .codeRequired
        }

        if let failureType = dic["failureType"] as? String, failureType == "5005" {
            return .failure(Strings.invalid2FACode)
        }

        // ipatool treats any other non-empty failureType as a hard failure
        // (loop stops). Returning .failure here — instead of falling through
        // to the accountInfo throw that the outer catch would retry — avoids
        // hammering Apple's auth endpoint with bad credentials, which can get
        // the account locked.
        if let failureType = dic["failureType"] as? String, !failureType.isEmpty {
            let message = (dic["dialog"] as? [String: Any])?["explanation"] as? String
                ?? (dic["customerMessage"] as? String)
            return .failure(message ?? "\(Strings.authFailed) (failureType: \(failureType))")
        }

        let failureMessage = (dic["dialog"] as? [String: Any])?["explanation"] as? String ?? (dic["customerMessage"] as? String)
        let accountInfoDic = try (dic["accountInfo"] as? [String: Any]).get(failureMessage ?? Strings.missingAccountInfo)
        let addressInfoDic = try (accountInfoDic["address"] as? [String: Any]).get(failureMessage ?? Strings.missingAddress)

        let account = try Account(
            email: email,
            password: password,
            appleId: accountInfoDic["appleId"] as? String,
            store: storeFront,
            firstName: addressInfoDic["firstName"] as? String,
            lastName: addressInfoDic["lastName"] as? String,
            passwordToken: dic["passwordToken"] as? String,
            directoryServicesIdentifier: dic["dsPersonId"] as? String,
            cookie: cookies,
            pod: pod
        )
        return .success(account)
    }
}
