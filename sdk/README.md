# Embedded JSON SDK

Import `gitlab.soraharu.com/XiaoXi/keycordon/sdk`. Construct one engine at startup and reuse it concurrently. For each decoded POST body:

```go
session, masked, err := engine.Rewrite(ctx, "/v1/chat/completions", body)
if err != nil { return err } // never forward body on failure
defer session.Close()
response, err := upstream(ctx, masked)
if err != nil { return err }
return send(session.RestoreJSON(response))
```

For streams, call `session.RestoreChunk` in order instead, once per complete JSON delta or group of complete single-line SSE events. This is not a byte-stream parser. Pending placeholder prefixes need a subsequent delta on the same logical stream; an incomplete suffix at EOF can be lost. The standalone proxy remains the lossless buffered option. Never share a Session across requests. Close on success, failure or cancellation. Unknown paths, malformed JSON objects and oversized bodies are rejected; the caller chooses the HTTP status. The SDK uses built-in rules, a per-request ephemeral vault and conditional instruction injection, not the proxy configuration file, persistent keys or historical mappings.
