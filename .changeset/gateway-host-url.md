---
'@tunedness/mcpguard-proxy': patch
'@tunedness/mcpguard': patch
---

The gateway no longer builds the request URL from the `Host` header. A `Host` such as
`127.0.0.1:3000/mcp/b#` made the URL's path diverge from the request target the client
actually sent, so the path the gateway routed on could be chosen through a header. The URL is
now built from the address the socket is bound to, with an IPv6 address in brackets
(`http://[::1]:3000/`; `--host ::1` is a valid binding). `Host` stays among the request headers
and the gateway still validates it against its allowed hosts, so a `Host` that is not allowed is
refused as before. A `Host` the URL parser cannot read is no longer a `400` from the transport;
it is judged by that same validation.
