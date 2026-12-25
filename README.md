# ApiClay for iOS

Call [ApiClay](https://apiclay.com) APIs directly from an iOS or macOS app, without a secret API key in the app and without your own server.

The app carries a public **App ID**. The SDK registers the device, keeps its pass fresh and sends your calls. Calls are billed to the ApiClay account that owns the App ID.

Needs iOS 15 or macOS 13 and later.

## Install

In Xcode, choose **File → Add Package Dependencies** and enter:

```
https://github.com/apiclay/apiclay-ios
```

Or in `Package.swift`:

```swift
.package(url: "https://github.com/apiclay/apiclay-ios", from: "1.0.0")
```

## Before you start

You need an App ID. There are two ways to get one.

**With your AI tool.** Connect the ApiClay MCP server `https://api.apiclay.com/v1/mcp` once, then ask, for example, "Build a recipe search app with ApiClay". The AI finds the APIs, creates the App ID and writes the start code. Claude Code, Cursor and Lovable connect with an ApiClay API key; ChatGPT connects with sign-in, no key. Steps: [apiclay.com/docs/apiclay-client-apps.md](https://apiclay.com/docs/apiclay-client-apps.md)

For a phone app made this way, the phone check is off at the start. You can turn it on in the dashboard.

**By hand in the dashboard.**

1. Open [Client Apps](https://apiclay.com/dashboard/client-apps) in your ApiClay dashboard.
2. Create a permission group with the API routes your app may call.
3. Create an App ID for iOS.

Never put an ApiClay API key in an app. Only the App ID (`app_...`) belongs there.

## Use

```swift
import ApiClay

await ApiClay.start(appId: "app_YOUR_IOS_ID")

let data = try await ApiClay.call("vendor/route", params: ["q": "paneer"])
let json = try JSONSerialization.jsonObject(with: data)
```

`call` returns the reply as `Data`. Replace `vendor/route` with an API username and one of its routes, as shown on the API's page at [apiclay.com](https://apiclay.com). The route must be in the app's permission group.

For a JSON body, use `body`:

```swift
let body = try JSONSerialization.data(withJSONObject: ["name": "Ravi"])
let data = try await ApiClay.call("vendor/route", method: "POST", body: body)
```

`start` reports a wrong setting on the first `call`. Use `try await ApiClay.startOrThrow(...)` to get that error at once.

The device pass is kept in the Keychain.

## Phone check

The SDK does Apple App Attest by itself. Add the **App Attest** capability to your app in Xcode, and enter your app's Apple details for the App ID in the dashboard. App Attest does not work in the Simulator, so test it on a real device.

## Errors

Failed calls throw an `ApiClay.SDKError`.

```swift
do {
    _ = try await ApiClay.call("vendor/route", params: ["q": "paneer"])
} catch ApiClay.SDKError.rateLimitReached(let retryAfter) {
    print("Try again in \(retryAfter) seconds")
}
```

| Code | Meaning | What to do |
|---|---|---|
| `.insufficientBalance` | The app owner's account is out of credits | Show "service temporarily unavailable"; the owner adds credits |
| `.rateLimitReached(retryAfter:)` | Too many calls | Wait `retryAfter` seconds, then try again |
| `.attestationRequired`, `.attestationFailed` | The phone check is on and did not pass | See the phone check section |
| `.bodyTooLarge` | The request body is over 256 KB | Send less data |
| `.requestTimeout`, `.networkError` | No answer from the network | Try again |
| `.notConfigured` | `call` ran before `start` | Call `ApiClay.start` first |
| `.invalidConfiguration`, `.invalidRoute` | The App ID, a setting or the route is written wrongly | Check it against the dashboard |
| `.apiError(code:message:status:retryAfter:)` | Any other answer, such as `APP_PAUSED` or `BLOCKED` | Read `code` and `message` |

## Licence

MIT. See [LICENSE](LICENSE).
