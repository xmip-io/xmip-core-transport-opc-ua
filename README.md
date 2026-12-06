# xmip-core-transport-opc-ua

OPC Unified Architecture (OPC UA) transport: one node's value is one Stream, in the binary encoding over TCP (OPC 10000-6). A Location opens a secure channel under security policy None and an anonymous session; a Receive Location reads its node's value, and a Send Location writes one, as a byte string. A technology of [xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

## Sessions and the target

A Location keeps one session per endpoint (`transport::Pool`), opened on its first receive or send, and lets it go before its channel token nears the end of its lifetime, since a channel is not renewed here. A value longer than the far end's receive buffer crosses in chunks. `Session` is one client's worth of server over a namespace in memory: what a test and the loopback stand at the far end.

A Location's address is the endpoint, `opc.tcp://host:4840/path`, kept whole (`Configured::own_terms`). A Send Location writes the node its address or target names in the fragment, `opc.tcp://host:4840/path#ns=2;s=Orders`, read by `net::Target` in [xmip-core-library-net](https://github.com/xmip-io/xmip-core-library-net), or a node id alone, `ns=2;s=Orders` or `i=2253`, on its own endpoint. The origin URI carries the endpoint, the node and the value's source timestamp, so a flow can tell a value read again from a new one.

## Acknowledgement

A receive is a `Read` of the node's value, which consumes nothing at the
server. Its verdict therefore has nothing to tell the server, whichever it is:
a receive cycle that did not complete loses nothing, and the next read finds
the value again. The value arrives whole.

## Security

- **The wire.** In the clear on receive and on send: security policy None, nothing signed or encrypted. A server that requires another policy refuses the channel, and the refusal says so.
- **What it presents.** Nothing: an anonymous identity token at `ActivateSession`. A Location naming a secret is refused as its node starts. The far end `Session` takes the anonymous token alone.
- **Not spoken yet.** The Sign and SignAndEncrypt security modes, and a user's identity token: a user name and password, or a certificate (open problem 278).

## The declaration

`src/declaration.rs` declares the settings and the scheme `opc.tcp`, which `Configured` reads; the crate builds with its `declaration` feature alone, as the capability's guide says: [The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration).

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `node` | receive | required | the node whose value is read, `ns=2;s=Orders` or `i=2253` |
| `timeout` | both | optional | how long a server stopping mid-answer is waited on |

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
