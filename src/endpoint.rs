//! The session services (OPC 10000-4 clause 5.6) and the endpoint a
//! server describes when it creates one: `CreateSession` names the
//! endpoint and comes back with the session's authentication token and
//! the endpoints the server offers, each with the user token policies it
//! takes; `ActivateSession` presents an identity — anonymous here, by the
//! policy id the endpoint listed — and `CloseSession` ends it.

use std::fmt;

use codec::cursor::Cursor;
use codec::writer::ByteWriter;
use transport::error::{Result, protocol_error};

use crate::channel::NONE_POLICY;
use crate::node::NodeId;
use crate::service::{RequestHeader, ResponseHeader, body};
use crate::wire::{UaBinary, UaBinaryWrite};

/// `CreateSessionRequest_Encoding_DefaultBinary`.
pub const CREATE_SESSION_REQUEST: u32 = 461;
/// `CreateSessionResponse_Encoding_DefaultBinary`.
pub const CREATE_SESSION_RESPONSE: u32 = 464;
/// `ActivateSessionRequest_Encoding_DefaultBinary`.
pub const ACTIVATE_SESSION_REQUEST: u32 = 467;
/// `ActivateSessionResponse_Encoding_DefaultBinary`.
pub const ACTIVATE_SESSION_RESPONSE: u32 = 470;
/// `CloseSessionRequest_Encoding_DefaultBinary`.
pub const CLOSE_SESSION_REQUEST: u32 = 473;
/// `CloseSessionResponse_Encoding_DefaultBinary`.
pub const CLOSE_SESSION_RESPONSE: u32 = 476;
/// `AnonymousIdentityToken_Encoding_DefaultBinary`.
const ANONYMOUS_IDENTITY_TOKEN: u32 = 321;

/// What this side says it is.
const APPLICATION_URI: &str = "urn:xmip:transport:opc-ua";
/// The transport profile of the binary encoding over TCP.
const BINARY_PROFILE: &str = "http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary";

/// The application description, a client's or a server's.
fn put_application(out: &mut Vec<u8>, kind: u32) {
    out.string(Some(APPLICATION_URI));
    out.string(Some(APPLICATION_URI));
    out.localized_text("Xmip");
    out.u32_le(kind);
    out.string(None);
    out.string(None);
    out.i32_le(0);
}

fn skip_application(reader: &mut Cursor<'_>) -> Result<()> {
    reader.string()?;
    reader.string()?;
    reader.skip_localized_text()?;
    reader.u32_le()?;
    reader.string()?;
    reader.string()?;
    for _ in 0..reader.count()? {
        reader.string()?;
    }
    Ok(())
}

/// `CreateSessionRequest`: this client, the endpoint, a name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateSession {
    pub header: RequestHeader,
    pub endpoint_url: String,
    pub session_name: String,
}

impl CreateSession {
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = body(CREATE_SESSION_REQUEST);
        self.header.put(&mut out);
        put_application(&mut out, 1);
        out.string(None);
        out.string(Some(&self.endpoint_url));
        out.string(Some(&self.session_name));
        out.byte_string(None);
        out.byte_string(None);
        out.f64_le(60_000.0);
        out.u32_le(0);
        out
    }

    /// # Errors
    /// Where the request is cut short.
    pub fn take(reader: &mut Cursor<'_>) -> Result<Self> {
        let header = RequestHeader::take(reader)?;
        skip_application(reader)?;
        reader.string()?;
        let endpoint_url = reader.string()?.unwrap_or_default();
        let session_name = reader.string()?.unwrap_or_default();
        Ok(Self {
            header,
            endpoint_url,
            session_name,
        })
    }
}

/// One endpoint a server describes: where, under which policy, and the
/// id of its anonymous token policy where it has one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub url: String,
    pub security_policy: String,
    pub anonymous_policy: Option<String>,
}

impl Endpoint {
    fn put(&self, out: &mut Vec<u8>) {
        out.string(Some(&self.url));
        put_application(out, 0);
        out.byte_string(None);
        out.u32_le(1);
        out.string(Some(&self.security_policy));
        out.i32_le(i32::from(self.anonymous_policy.is_some()));
        if let Some(policy) = &self.anonymous_policy {
            out.string(Some(policy));
            out.u32_le(0);
            out.string(None);
            out.string(None);
            out.string(None);
        }
        out.string(Some(BINARY_PROFILE));
        out.byte(0);
    }

    fn take(reader: &mut Cursor<'_>) -> Result<Self> {
        let url = reader.string()?.unwrap_or_default();
        skip_application(reader)?;
        reader.byte_string()?;
        reader.u32_le()?;
        let security_policy = reader.string()?.unwrap_or_default();
        let mut anonymous_policy = None;
        for _ in 0..reader.count()? {
            let policy_id = reader.string()?;
            let token_type = reader.u32_le()?;
            reader.string()?;
            reader.string()?;
            reader.string()?;
            if token_type == 0 && anonymous_policy.is_none() {
                anonymous_policy = policy_id;
            }
        }
        reader.string()?;
        reader.byte()?;
        Ok(Self {
            url,
            security_policy,
            anonymous_policy,
        })
    }
}

/// `CreateSessionResponse`: the session, its token, and the endpoints.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionCreated {
    pub header: ResponseHeader,
    pub session_id: NodeId,
    /// The session's authentication token.
    pub token: NodeId,
    pub endpoints: Vec<Endpoint>,
}

/// The session's authentication token is a secret, so it is left out.
impl fmt::Debug for SessionCreated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionCreated")
            .field("header", &self.header)
            .field("session_id", &self.session_id)
            .field("endpoints", &self.endpoints)
            .finish_non_exhaustive()
    }
}

impl SessionCreated {
    /// # Panics
    /// Where more endpoints are listed than an `Int32` counts, which no
    /// server offers and no memory holds.
    #[must_use]
    #[expect(
        clippy::expect_used,
        reason = "the panic documented above: the endpoints are the session's own, or were read \
                  under net::MAX_BODY, far fewer than an Int32 counts"
    )]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = body(CREATE_SESSION_RESPONSE);
        self.header.put(&mut out);
        self.session_id.put(&mut out);
        self.token.put(&mut out);
        out.f64_le(60_000.0);
        out.byte_string(None);
        out.byte_string(None);
        out.i32_le(
            i32::try_from(self.endpoints.len())
                .expect("the endpoints should be fewer than an Int32 counts, as a server offers"),
        );
        for endpoint in &self.endpoints {
            endpoint.put(&mut out);
        }
        out.i32_le(0);
        out.string(None);
        out.byte_string(None);
        out.u32_le(0);
        out
    }

    /// # Errors
    /// Where the response is cut short.
    pub fn take(reader: &mut Cursor<'_>) -> Result<Self> {
        let header = ResponseHeader::take(reader)?;
        let session_id = reader.node_id()?;
        let token = reader.node_id()?;
        reader.f64_le()?;
        reader.byte_string()?;
        reader.byte_string()?;
        let mut endpoints = Vec::new();
        for _ in 0..reader.count()? {
            endpoints.push(Endpoint::take(reader)?);
        }
        Ok(Self {
            header,
            session_id,
            token,
            endpoints,
        })
    }

    /// The anonymous policy id of the first endpoint under policy None
    /// that has one.
    ///
    /// # Errors
    /// Where no endpoint offers an anonymous login over None.
    pub fn anonymous_policy(&self) -> Result<&str> {
        self.endpoints
            .iter()
            .filter(|endpoint| endpoint.security_policy == NONE_POLICY)
            .find_map(|endpoint| endpoint.anonymous_policy.as_deref())
            .ok_or_else(|| {
                protocol_error("the server offers no anonymous login under security policy None")
            })
    }
}

/// `ActivateSessionRequest` with an anonymous identity under `policy_id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivateSession {
    pub header: RequestHeader,
    pub policy_id: String,
}

impl ActivateSession {
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = body(ACTIVATE_SESSION_REQUEST);
        self.header.put(&mut out);
        out.string(None);
        out.byte_string(None);
        out.i32_le(0);
        out.i32_le(0);
        NodeId::numeric(0, ANONYMOUS_IDENTITY_TOKEN).put(&mut out);
        out.byte(1);
        let mut token = Vec::with_capacity(4usize.saturating_add(self.policy_id.len()));
        token.string(Some(&self.policy_id));
        out.byte_string(Some(&token));
        out.string(None);
        out.byte_string(None);
        out
    }

    /// # Errors
    /// Where the request is cut short or presents an identity other than
    /// anonymous.
    pub fn take(reader: &mut Cursor<'_>) -> Result<Self> {
        let header = RequestHeader::take(reader)?;
        reader.string()?;
        reader.byte_string()?;
        for _ in 0..reader.count()? {
            reader.byte_string()?;
            reader.byte_string()?;
        }
        for _ in 0..reader.count()? {
            reader.string()?;
        }
        let identity = reader.node_id()?;
        if identity != NodeId::numeric(0, ANONYMOUS_IDENTITY_TOKEN) || reader.byte()? != 1 {
            return Err(protocol_error(format!(
                "an identity token of type {identity}, and this side takes anonymous"
            )));
        }
        let token = reader.byte_string()?.unwrap_or_default();
        let policy_id = Cursor::new(token).string()?.unwrap_or_default();
        Ok(Self { header, policy_id })
    }
}

/// `ActivateSessionResponse`: nothing beyond the header.
#[must_use]
pub fn session_activated(header: &ResponseHeader) -> Vec<u8> {
    let mut out = body(ACTIVATE_SESSION_RESPONSE);
    header.put(&mut out);
    out.byte_string(None);
    out.i32_le(0);
    out.i32_le(0);
    out
}

/// `CloseSessionRequest`, subscriptions deleted with it.
#[must_use]
pub fn close_session(header: &RequestHeader) -> Vec<u8> {
    let mut out = body(CLOSE_SESSION_REQUEST);
    header.put(&mut out);
    out.bool(true);
    out
}

/// `CloseSessionResponse`: the header alone.
#[must_use]
pub fn session_closed(header: &ResponseHeader) -> Vec<u8> {
    let mut out = body(CLOSE_SESSION_RESPONSE);
    header.put(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;
    use crate::service::{GOOD, type_of};

    fn request() -> RequestHeader {
        RequestHeader {
            token: NodeId::numeric(0, 0),
            timestamp: 1,
            handle: 5,
            timeout_hint: 10_000,
        }
    }

    #[test]
    fn a_session_is_created_with_the_endpoints_and_the_anonymous_policy_found() {
        let create = CreateSession {
            header: request(),
            endpoint_url: "opc.tcp://localhost:4840/xmip".to_string(),
            session_name: "xmip".to_string(),
        };
        let bytes = create.to_bytes();
        let (id, mut reader) = type_of(&bytes).expect("type");
        assert_eq!(id, CREATE_SESSION_REQUEST);
        assert_eq!(CreateSession::take(&mut reader).expect("create"), create);
        let created = SessionCreated {
            header: ResponseHeader::new(5, GOOD),
            session_id: NodeId::numeric(1, 42),
            token: NodeId::string(0, "token"),
            endpoints: vec![
                Endpoint {
                    url: "opc.tcp://localhost:4840/xmip".to_string(),
                    security_policy: "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"
                        .to_string(),
                    anonymous_policy: Some("anon-secure".to_string()),
                },
                Endpoint {
                    url: "opc.tcp://localhost:4840/xmip".to_string(),
                    security_policy: NONE_POLICY.to_string(),
                    anonymous_policy: None,
                },
                Endpoint {
                    url: "opc.tcp://localhost:4840/xmip".to_string(),
                    security_policy: NONE_POLICY.to_string(),
                    anonymous_policy: Some("anonymous".to_string()),
                },
            ],
        };
        let bytes = created.to_bytes();
        let (id, mut reader) = type_of(&bytes).expect("type");
        assert_eq!(id, CREATE_SESSION_RESPONSE);
        let read = SessionCreated::take(&mut reader).expect("created");
        assert_eq!(read, created);
        assert_eq!(read.anonymous_policy().expect("policy"), "anonymous");
        let none = SessionCreated {
            endpoints: Vec::new(),
            ..created
        };
        assert_matches!(none.anonymous_policy(), Err(_));
    }

    #[test]
    fn a_session_is_activated_anonymously_and_closed() {
        let activate = ActivateSession {
            header: request(),
            policy_id: "anonymous".to_string(),
        };
        let bytes = activate.to_bytes();
        let (id, mut reader) = type_of(&bytes).expect("type");
        assert_eq!(id, ACTIVATE_SESSION_REQUEST);
        assert_eq!(
            ActivateSession::take(&mut reader).expect("activate"),
            activate
        );
        let bytes = session_activated(&ResponseHeader::new(5, GOOD));
        let (id, mut reader) = type_of(&bytes).expect("type");
        assert_eq!(id, ACTIVATE_SESSION_RESPONSE);
        assert_eq!(
            ResponseHeader::take(&mut reader).expect("header").result,
            GOOD
        );
        let bytes = close_session(&request());
        let (id, mut reader) = type_of(&bytes).expect("type");
        assert_eq!(id, CLOSE_SESSION_REQUEST);
        assert_eq!(RequestHeader::take(&mut reader).expect("header"), request());
        assert!(reader.bool().expect("delete subscriptions"));
        let bytes = session_closed(&ResponseHeader::new(5, GOOD));
        let (id, _) = type_of(&bytes).expect("type");
        assert_eq!(id, CLOSE_SESSION_RESPONSE);
        let mut user = body(ACTIVATE_SESSION_REQUEST);
        request().put(&mut user);
        user.string(None);
        user.byte_string(None);
        user.i32_le(0);
        user.i32_le(0);
        NodeId::numeric(0, 324).put(&mut user);
        user.byte(1);
        let bytes = user;
        let (_, mut reader) = type_of(&bytes).expect("type");
        let error = ActivateSession::take(&mut reader).expect_err("a user name token");
        assert!(error.message.contains("i=324"), "{error}");
    }
}
