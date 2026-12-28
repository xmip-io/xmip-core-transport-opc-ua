#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    warn(
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        reason = "reads OPC UA a Party sent: a length or offset that does not fit is refused, \
                  never a panic; the tests index bytes they wrote themselves"
    )
)]

//! Streams that arrive as the value of an OPC UA node. One value is one
//! Stream, the node it was read from kept beside it.
//!
//! OPC UA is how a plant's machines are read and told: a server holds an
//! address space of nodes, a client opens a secure channel and a session
//! and reads or writes their attributes (OPC 10000). What is spoken here
//! is the binary encoding over TCP (OPC 10000-6): Hello and Acknowledge,
//! `OpenSecureChannel` under security policy None, `CreateSession` and
//! `ActivateSession` with an anonymous identity, then a `Read` or a
//! `Write` of one node's value attribute as a byte string, in chunks
//! where the value is longer than the far end's buffer. A Receive
//! Location reads its node; a Send Location writes to one. [`Session`] is
//! one client's worth of server over a namespace in memory, what a test
//! and the loopback put at the far end. Signing and encryption are
//! the other policies' and join with the capability's identity work; a
//! server that requires them refuses the channel, and this transport
//! says so.
//!
//! A node's value is not an artifact to claim — it is read, not taken —
//! so [`Transport::claims`] answers `None`, ADR-0024. A Receive Location
//! that polls reads the same value until it is written again; the source
//! timestamp is on the origin so the flow can tell a re-read from a new
//! value. **For the same reason a receive's verdict has nothing to tell
//! the server**: a read consumes nothing, and a cycle that did not
//! complete loses nothing.
//!
//! The origin URI is the endpoint and the node: `opc-ua://host:4840/path
//! #ns=2;s=Orders?source=<timestamp>`. A send target is
//! `opc.tcp://host:4840/path#ns=2;s=Orders`, or a node id alone —
//! `ns=2;s=Orders`, `i=2253` — on the configured endpoint.
//!
//! **Built with its `declaration` feature alone** the crate is
//! [`declaration`].

#[cfg(feature = "default")]
pub mod attribute;
#[cfg(feature = "default")]
pub mod channel;
#[cfg(feature = "default")]
pub mod client;
#[cfg(feature = "declaration")]
pub mod declaration;
#[cfg(feature = "default")]
pub mod endpoint;
#[cfg(feature = "default")]
pub mod node;
#[cfg(feature = "default")]
pub mod service;
#[cfg(feature = "default")]
pub mod session;
#[cfg(feature = "default")]
pub mod wire;

#[cfg(feature = "default")]
use std::net::TcpListener;
#[cfg(feature = "default")]
use std::time::Duration;

#[cfg(feature = "default")]
pub use client::Client;
#[cfg(feature = "default")]
use net::Target;
#[cfg(feature = "default")]
pub use node::NodeId;
#[cfg(feature = "default")]
pub use session::{Event, Session};
#[cfg(feature = "default")]
use transport::ArrivalIdentity;
#[cfg(feature = "default")]
use transport::error::{Result, protocol_error};
#[cfg(feature = "default")]
use transport::listening::{Accepting, Listening};
#[cfg(feature = "default")]
use transport::loopback::{FarEnd, LOOPBACK_TIMEOUT, Loopback};
#[cfg(feature = "default")]
use transport::socket;
#[cfg(feature = "default")]
use transport::{Acknowledgement, Arrived, Configured, Directions, Pool, Taken, Transport};
#[cfg(feature = "default")]
pub use wire::DataValue;
#[cfg(feature = "default")]
use xcore::settings::{Read, Settings};

/// The endpoint path the loopback pair agrees on; its node is `ns=2;s=Probe`.
#[cfg(feature = "default")]
const LOOPBACK_PATH: &str = "/xmip";

#[cfg(feature = "default")]
#[derive(Clone, Debug)]
pub struct OpcUaTransport {
    /// `opc.tcp://host:port/path`.
    endpoint: String,
    node: NodeId,
    timeout: Option<Duration>,
    /// The sessions a send writes on and a receive reads on, activated once
    /// per endpoint and kept.
    sessions: Pool<Client>,
}

#[cfg(feature = "default")]
impl OpcUaTransport {
    /// Speak to the server at `endpoint` — `opc.tcp://host:4840/path` —
    /// about `node`.
    #[must_use]
    pub fn new(endpoint: impl Into<String>, node: NodeId) -> Self {
        Self {
            endpoint: endpoint.into(),
            node,
            timeout: None,
            sessions: Pool::new(),
        }
    }

    /// Connect to the endpoint with a session activated.
    ///
    /// # Errors
    /// Where the endpoint cannot be read, the server not reached, or the
    /// session not opened.
    pub fn connect(&self) -> Result<Client> {
        let (authority, _) = split(&self.endpoint)?;
        Client::connect(authority, &self.endpoint, self.timeout)
    }

    /// Bind as the far end clients connect to, and report the address.
    /// The endpoint's authority is the bind address here.
    ///
    /// # Errors
    /// Where the address is taken, malformed, or not permitted.
    pub fn bind(&self) -> Result<(TcpListener, String)> {
        socket::bind_tcp(split(&self.endpoint)?.0)
    }

    /// Accept one client on an already-bound listener.
    ///
    /// # Errors
    /// Where the connection could not be accepted or the client did not
    /// open a channel under policy None.
    pub fn accept_one(&self, listener: &TcpListener) -> Result<Session> {
        Session::accept(listener, self.timeout)
    }

    /// Where a target names the endpoint and node itself —
    /// `opc.tcp://host:port/path#node` — or is a node id alone on this
    /// transport's endpoint.
    fn resolve<'a>(&'a self, target: &'a str) -> Result<(&'a str, NodeId)> {
        if let Some(named) = Target::under(Self::SCHEMES, target) {
            let node = named.fragment().ok_or_else(|| {
                protocol_error(format!(
                    "{target:?} names no node: opc.tcp://host/path#node"
                ))
            })?;
            return Ok((named.absolute(), NodeId::parse(node)?));
        }
        Ok((&self.endpoint, NodeId::parse(target)?))
    }
}

/// The authority and path of `opc.tcp://host:port/path`.
#[cfg(feature = "default")]
fn split(endpoint: &str) -> Result<(&str, &str)> {
    Target::under(<OpcUaTransport as Configured>::SCHEMES, endpoint)
        .map(|named| (named.authority(), named.path()))
        .ok_or_else(|| protocol_error(format!("{endpoint:?} is not opc.tcp://host:port/path")))
}

#[cfg(feature = "default")]
impl Transport for OpcUaTransport {
    fn name(&self) -> &'static str {
        "opc-ua"
    }

    fn directions(&self) -> Directions {
        Directions::BOTH
    }

    fn arrivals(&self) -> transport::Arrivals {
        transport::Arrivals::Ordered("a poll reads again what is not yet told")
    }

    fn waiting(&self) -> transport::Waiting {
        transport::Waiting::Polled("a read of the node returns at once")
    }

    /// The node's value, one Stream, whole, read on the session kept for
    /// the endpoint: activated on the first receive. None where the value
    /// is null; asked for again where its status says it may recover
    /// ([`service::unread`]), a value not Good never handed over. The verdict has nothing to tell the server, whichever it is:
    /// a `Read` consumes nothing, so a cycle that did not complete loses
    /// nothing — the next read finds the value again.
    fn receive_up_to(&self, _most: usize) -> Result<Vec<Arrived>> {
        let value = self.sessions.exchange(
            self.endpoint.as_str(),
            || self.connect(),
            |client| client.read(&self.node),
        )?;
        if value.status != service::GOOD {
            return Err(service::unread(&self.node, value.status));
        }
        let Some(bytes) = value.bytes else {
            return Ok(Vec::new());
        };
        let (authority, path) = split(&self.endpoint)?;
        let source = value.source_timestamp.unwrap_or(0);
        let origin = format!("opc-ua://{authority}/{path}#{}?source={source}", self.node);
        Ok(vec![
            Arrived::whole(origin, bytes, Acknowledgement::unconsumed()).scheduled(),
        ])
    }

    fn sending(&self) -> transport::Sending {
        transport::Sending::Gathered("one OPC UA Write carries the whole value")
    }

    fn taking(&self) -> transport::Taking {
        transport::Taking::Whole("one OPC UA Read answers the whole value")
    }

    /// Write the node's value on the session kept for the endpoint,
    /// activated on the first send to it.
    fn send_from(&self, target: &str, outgoing: transport::Outgoing<'_>) -> Result<()> {
        let bytes: &[u8] = &outgoing.gather()?;
        let (endpoint, node) = self.resolve(target)?;
        let (authority, _) = split(endpoint)?;
        self.sessions.exchange(
            endpoint,
            || Client::connect(authority, endpoint, self.timeout),
            |client| client.write(&node, bytes),
        )
    }
}

#[cfg(feature = "default")]
impl Configured for OpcUaTransport {
    const SETTINGS: &'static Settings = declaration::SETTINGS;
    const SCHEMES: &'static [&'static str] = declaration::SCHEMES;

    /// The whole address: the endpoint URL is what a session names to the server.
    fn own_terms(address: &str) -> &str {
        address
    }

    fn timeout_kept(&mut self) -> Option<&mut dyn transport::configured::TimeoutKept> {
        Some(&mut self.timeout)
    }

    /// A Send Location's target names the node it writes, so it reads none.
    fn configured(address: &str, settings: &Read) -> Result<Self> {
        let node = match settings.optional_text("node") {
            Some(node) => NodeId::parse(node)?,
            None => NodeId::numeric(0, 0),
        };
        Ok(Self::new(address, node))
    }
}

#[cfg(feature = "default")]
impl OpcUaTransport {
    /// Both ends on this machine: an ephemeral local port, one node, the
    /// loopback timeout on every read.
    #[must_use]
    pub fn loopback() -> Self {
        let node = NodeId::string(2, "Probe");
        Self::new(format!("opc.tcp://127.0.0.1:0{LOOPBACK_PATH}"), node)
            .timing_out_after(LOOPBACK_TIMEOUT)
    }
}

#[cfg(feature = "default")]
impl Accepting for OpcUaTransport {
    fn take_one(self, listener: &TcpListener) -> Result<Taken> {
        // The client keeps its session for the next write.
        self.accept_one(listener)?
            .next_write()?
            .ok_or_else(|| protocol_error("the client closed without writing"))
    }
}

#[cfg(feature = "default")]
impl Loopback for OpcUaTransport {
    fn arrival_identity(&self) -> ArrivalIdentity {
        ArrivalIdentity::Unnamed(
            "Xmip reads the server's node itself, so the server it read is in its origin",
        )
    }

    fn far_end(&self) -> Result<Box<dyn FarEnd>> {
        Ok(Box::new(Listening::new(self.clone(), self.bind()?)))
    }

    fn send_to(&self, address: &str, payload: &[u8]) -> Result<()> {
        Self::new(
            format!("opc.tcp://{address}{LOOPBACK_PATH}"),
            self.node.clone(),
        )
        .timing_out_after(LOOPBACK_TIMEOUT)
        .send(&self.node.to_string(), payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;
    use std::collections::BTreeMap;
    use transport::payload::edge_payloads;

    #[test]
    fn opc_ua_declares_its_settings_and_reads_through_them() {
        use xcore::settings::{Applies, given};
        OpcUaTransport::SETTINGS.assert_sound();
        let endpoint = "opc.tcp://plant:4840/line";
        let given = [given("node", "ns=2;s=Orders"), given("timeout", "2s")];
        let built = OpcUaTransport::open(endpoint, Applies::Receive, &given).expect("built");
        assert_eq!(built.endpoint, endpoint);
        assert_eq!(built.node.to_string(), "ns=2;s=Orders");
        assert_eq!(built.timeout, Some(secs(2)));
        assert_matches!(
            OpcUaTransport::open(endpoint, Applies::Send, &given[1..]),
            Ok(_)
        );
        let Err(refused) = OpcUaTransport::open(endpoint, Applies::Receive, &given[1..]) else {
            panic!("node is required");
        };
        assert!(refused.message.contains("\"node\""), "{}", refused.message);
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    fn node() -> NodeId {
        NodeId::string(2, "Orders")
    }

    #[test]
    fn the_loopback_writes_one_value_and_takes_it_in_chunks_where_long() {
        let pair = OpcUaTransport::loopback();
        let arrived = pair.round(b"ISA*00*").expect("round");
        assert_eq!(arrived.bytes, b"ISA*00*");
        assert!(arrived.origin_uri.starts_with("opc-ua://127.0.0.1:"));
        assert!(arrived.origin_uri.ends_with("#ns=2;s=Probe"));
        let long: Vec<u8> = (0..200_000u32).map(|n| (n % 251) as u8).collect();
        assert_eq!(pair.round(&long).expect("four chunks").bytes, long);
        assert_eq!(pair.name(), "opc-ua");
        assert_eq!(pair.directions(), Directions::BOTH);
        assert!(pair.claims().is_none(), "a value is read, not taken");
    }

    #[test]
    fn the_loopback_returns_the_edge_payloads_whole() {
        let pair = OpcUaTransport::loopback();
        assert_matches!(pair.ceiling(), None);
        for (name, payload) in edge_payloads() {
            assert_matches!(pair.refuses(&payload), None, "{name}");
            let arrived = pair.round(&payload).expect(name);
            assert_eq!(arrived.bytes, payload, "{name}");
        }
    }

    #[test]
    fn a_receive_reads_the_node_and_a_send_writes_the_node_the_target_names() {
        let far_end =
            OpcUaTransport::new("opc.tcp://127.0.0.1:0/plant", node()).timing_out_after(secs(2));
        let (listener, address) = far_end.bind().expect("binding");
        let near = std::thread::spawn(move || {
            let endpoint = format!("opc.tcp://{address}/plant");
            let near = OpcUaTransport::new(&endpoint, node()).timing_out_after(secs(2));
            let read = near.receive()?;
            near.send(&format!("{endpoint}#ns=2;s=Recipe"), b"\0\xff")?;
            let opened = near.sessions.opened();
            drop(near);
            let unknown = OpcUaTransport::new(&endpoint, NodeId::string(2, "Unknown"))
                .timing_out_after(secs(2))
                .receive();
            Ok::<_, transport::TransportError>((read, opened, unknown))
        });
        let mut values = BTreeMap::new();
        values.insert(node(), b"ISA*00*".to_vec());
        let mut session = far_end
            .accept_one(&listener)
            .expect("accepting")
            .with_values(values);
        assert!(session.endpoint_url().ends_with("/plant"));
        let mut events = Vec::new();
        while let Some(event) = session.next_event().expect("event") {
            events.push(event);
        }
        // One endpoint, so one session reads and writes: activated once.
        assert_eq!(events.len(), 4, "{events:?}");
        assert_eq!(events[0], Event::SessionCreated("xmip".to_string()));
        assert_eq!(events[1], Event::SessionActivated("anonymous".to_string()));
        assert_eq!(events[2], Event::Read(node()));
        let Event::Written(written) = &events[3] else {
            panic!("a write: {events:?}");
        };
        assert_eq!(written.bytes, b"\0\xff");
        assert!(written.origin_uri.ends_with("#ns=2;s=Recipe"));
        assert_eq!(
            session.value(&NodeId::string(2, "Recipe")),
            Some(&b"\0\xff"[..])
        );
        let mut session = far_end.accept_one(&listener).expect("second");
        while session.next_event().expect("event").is_some() {}
        let (read, opened, unknown) = near.join().expect("thread").expect("near");
        assert_eq!(opened, 1);
        assert_eq!(read.len(), 1);
        let read = read.into_iter().next().expect("one");
        assert!(read.defers(), "a read consumes nothing: nothing to lose");
        let read = read.taken().expect("taken");
        assert_eq!(read.bytes, b"ISA*00*");
        assert!(read.origin_uri.starts_with("opc-ua://127.0.0.1:"));
        assert!(read.origin_uri.contains("/plant#ns=2;s=Orders?source="));
        let unknown = unknown.expect_err("an unknown node is refused");
        assert!(unknown.message.contains("no such node"), "{unknown}");
        assert!(!unknown.retryable);
    }

    #[test]
    fn a_thousand_writes_open_one_session_and_a_session_the_server_closed_is_replaced() {
        const SENDS: usize = 1000;
        let far_end =
            OpcUaTransport::new("opc.tcp://127.0.0.1:0/plant", node()).timing_out_after(secs(5));
        let (listener, address) = far_end.bind().expect("binding");
        let near = OpcUaTransport::new(format!("opc.tcp://{address}/plant"), node())
            .timing_out_after(secs(5));
        let sending = near.clone();
        let sender = std::thread::spawn(move || {
            for n in 0..SENDS {
                sending.send("ns=2;s=Orders", n.to_string().as_bytes())?;
            }
            sending.send("ns=2;s=Orders", b"after the close")
        });
        // One channel and one activated session for every write.
        let mut session = far_end.accept_one(&listener).expect("accepting");
        for n in 0..SENDS {
            let written = session.next_write().expect("write").expect("one");
            assert_eq!(written.bytes, n.to_string().as_bytes());
        }
        drop(session);
        let mut again = far_end.accept_one(&listener).expect("a new session");
        let last = again.next_write().expect("write").expect("one");
        assert_eq!(last.bytes, b"after the close");
        sender.join().expect("thread").expect("sending");
        assert_eq!(near.sessions.opened(), 2);
    }

    #[test]
    fn a_thousand_receives_open_one_session_and_a_session_the_server_closed_is_replaced() {
        const RECEIVES: usize = 1000;
        let far_end =
            OpcUaTransport::new("opc.tcp://127.0.0.1:0/plant", node()).timing_out_after(secs(5));
        let (listener, address) = far_end.bind().expect("binding");
        let near = OpcUaTransport::new(format!("opc.tcp://{address}/plant"), node())
            .timing_out_after(secs(5));
        let (go, going) = std::sync::mpsc::channel();
        let receiver = std::thread::spawn(move || {
            for _ in 0..RECEIVES {
                assert_eq!(near.receive()?.len(), 1);
            }
            // A send on the same kept session says the receives are done.
            near.send("ns=2;s=Orders", b"received")?;
            going.recv().expect("go");
            Ok::<_, transport::TransportError>((near.receive()?, near.sessions.opened()))
        });
        let mut values = BTreeMap::new();
        values.insert(node(), b"ISA*00*".to_vec());
        let mut session = far_end
            .accept_one(&listener)
            .expect("accepting")
            .with_values(values.clone());
        let marker = session.next_write().expect("served").expect("the marker");
        assert_eq!(marker.bytes, b"received");
        drop(session);
        go.send(()).expect("went");
        let mut again = far_end
            .accept_one(&listener)
            .expect("accepting")
            .with_values(values.clone());
        while again.next_event().expect("served").is_some() {}
        let (arrived, opened) = receiver.join().expect("thread").expect("received");
        assert_eq!(arrived.len(), 1);
        assert_eq!(opened, 2);
    }

    #[test]
    fn a_bad_target_another_policy_and_a_call_before_the_session_are_refused() {
        let far_end =
            OpcUaTransport::new("opc.tcp://127.0.0.1:0/plant", node()).timing_out_after(secs(2));
        assert_matches!(far_end.resolve("Orders"), Err(_));
        assert_matches!(far_end.resolve("opc.tcp://h:4840/plant"), Err(_), "no node");
        assert_eq!(
            far_end.resolve("i=2253").expect("bare"),
            ("opc.tcp://127.0.0.1:0/plant", NodeId::numeric(0, 2253))
        );
        assert_matches!(OpcUaTransport::new("http://h/", node()).bind(), Err(_));
        let (listener, address) = far_end.bind().expect("binding");
        let caller = std::thread::spawn(move || {
            let stream = socket::connect_tcp(&address, Some(secs(2))).expect("connect");
            let (mut reader, mut writer) = socket::split(stream).expect("split");
            let hello = channel::Hello {
                limits: channel::Limits::DEFAULT,
                endpoint_url: format!("opc.tcp://{address}/plant"),
            };
            channel::write_raw(&mut writer, channel::HELLO, b'F', &hello.to_bytes())
                .expect("hello");
            channel::expect_raw(&mut reader, 1 << 20).expect("ack");
            let open = service::OpenChannel {
                header: service::RequestHeader::new(NodeId::numeric(0, 0), 1, 1000),
                requested_lifetime: 1000,
            };
            let message = channel::Secure {
                kind: channel::OPEN,
                channel_id: 0,
                token_id: 0,
                sequence: 1,
                request_id: 1,
                body: open.to_bytes(),
            };
            channel::write_secure(&mut writer, &message, 4096).expect("open");
            let opened = channel::expect_secure(&mut reader, 1 << 20).expect("opened");
            let read = attribute::Read {
                header: service::RequestHeader::new(NodeId::numeric(0, 0), 2, 1000),
                node: node(),
            };
            let message = channel::Secure {
                kind: channel::MESSAGE,
                channel_id: opened.channel_id,
                token_id: opened.token_id,
                sequence: 2,
                request_id: 2,
                body: read.to_bytes(),
            };
            channel::write_secure(&mut writer, &message, 4096).expect("read");
            let answer = channel::expect_secure(&mut reader, 1 << 20).expect("answer");
            let (id, mut reader) = service::type_of(&answer.body).expect("type");
            (
                id,
                service::ResponseHeader::take(&mut reader)
                    .expect("header")
                    .result,
            )
        });
        let mut session = far_end.accept_one(&listener).expect("accepting");
        while session.next_event().expect("event").is_some() {}
        assert_eq!(
            caller.join().expect("thread"),
            (service::SERVICE_FAULT, service::BAD_SESSION_ID_INVALID)
        );
    }
}
