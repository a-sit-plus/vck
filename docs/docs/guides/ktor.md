# HTTP Stacks

The protocol clients in `vck-openid` never send requests themselves: each call returns an `HttpExchange` that you send
with any HTTP client. The clients in `vck-openid-ktor` do this with Ktor. On the server, results convert to a
`PreparedHttpResponse` that any framework can write out.
{ .vck-lead }

| Without Ktor (`vck-openid`) | With Ktor (`vck-openid-ktor`) |
| --- | --- |
| `OAuth2ProtocolClient` | `OAuth2KtorClient` |
| `OpenId4VciProtocolClient` | `OpenId4VciKtorClient` |
| `OpenId4VpProtocolClient` with `OpenId4VpHolder` | `OpenId4VpKtorHolder` |

The Ktor clients also run the calls of a flow in the right order. Without them, your code makes each call itself, as
the [Wallet](wallet.md) guide shows for both variants.

## With Ktor

Pass your app's `HttpClient` to the clients. They use a copy of it that does not follow redirects.

```kotlin
--8<-- "docs/KtorClientExamples.kt:ktor-client-setup"
```

1. A persistent cookie storage keeps the user's session at the issuer across the login in the browser.
2. Each call sends its requests itself and returns the result, without an `HttpExchange`.

!!! warning "No retrying plugins"
    Plugins of the `HttpClient` must not re-send requests or react to error statuses, e.g. `HttpRequestRetry` or an
    `Auth` provider. DPoP proofs are single-use, and a re-sent presentation response submits the presentation twice.

## Without Ktor

An exchange hands you one request at a time. Send it, pass the response back, and repeat until the exchange is done:

```kotlin
--8<-- "docs/HttpExchangeExamples.kt:http-exchange-execute"
```

1. `send()` is yours, see below.

`send` turns a `PreparedHttpRequest` into a request of your HTTP client, and its answer into a `ReceivedHttpResponse`.
It must not follow redirects, and it must return responses with an error status instead of throwing: the exchange
handles both. The same rule as for Ktor applies: nothing may re-send a request.

=== "OkHttp"

    ```kotlin
    --8<-- "docs/OkHttpExamples.kt:okhttp-client-send"
    ```

    1. No redirects, and no silent retries: OkHttp would otherwise re-send a request after a connection failure.
    2. As bytes: OkHttp appends a charset to the content type of a `String` body.
    3. OkHttp refuses a `POST` without a body, which VC-K sends to the nonce endpoint.
    4. OkHttp returns error statuses as responses.

=== "Spring RestClient"

    ```kotlin
    --8<-- "docs/SpringExamples.kt:spring-client-send"
    ```

    1. The JDK client with redirects switched off. Other request factories may follow them.
    2. `exchange` hands over every response. `retrieve` would throw for a `4xx` or `5xx` status.

Both clients block, so call `execute` from a dispatcher meant for blocking I/O, e.g. `Dispatchers.IO`.

On iOS, `HttpExchange.run(as:)` from the Swift package does the same with `URLSession`; see
[iOS and the Swift Package](ios.md).

## Server Side

`OpenId4VciServer`, `SimpleAuthorizationService` and `OpenId4VpVerifier` return `PreparedHttpResponse`s. Write out the
status, every header in `headers`, and the `body` with its content type, unchanged:

=== "Spring"

    ```kotlin
    --8<-- "docs/SpringExamples.kt:spring-server-response"
    ```

=== "http4k"

    ```kotlin
    --8<-- "docs/Http4kExamples.kt:http4k-server-response"
    ```

=== "Ktor"

    ```kotlin
    --8<-- "docs/KtorServerExamples.kt:ktor-server-response"
    ```

The [Issuer](issuer.md#expose-the-endpoints) guide uses these in a controller and in routes; the
[Verifier](verifier.md) guide returns its responses the same way.
