//! Connection setup: rendezvous punch request, direct TCP punch, relay fallback and the
//! peer key exchange. A trimmed copy of `Client::_start_inner`, `connect`, `secure_connection`,
//! `request_relay` and `create_relay` in `src/client.rs`, and of the key exchange helpers in
//! `src/common.rs`, without WebRTC, UDP/KCP, IPv6 punch, WebSocket and switch-sides.

use std::net::SocketAddr;

use base::message_proto::*;
use hbb_common::{
    anyhow::{anyhow, Context},
    base64::{engine::general_purpose::STANDARD, Engine},
    bail,
    bytes::Bytes,
    config::{self, Config, CONNECT_TIMEOUT, READ_TIMEOUT, RELAY_PORT, RENDEZVOUS_PORT},
    is_domain_port_str, is_ip_str, log,
    protobuf::{Enum, Message as _},
    rendezvous_proto::*,
    socket_client::{check_port, connect_tcp, connect_tcp_local, ipv4_to_ipv6},
    sodiumoxide::crypto::{box_, secretbox, sign},
    tcp::{kx_version_for, KxTranscript, KX_PARAMS_DOMAIN},
    timeout,
    tokio::time::{Duration, Instant},
    uuid::Uuid,
    AddrMangle, ResultType, Stream,
};

/// The RustDesk client version this tool presents itself as; the peer gates features on it.
pub const CLIENT_VERSION: &str = "1.5.3";

pub struct Connection {
    pub stream: Stream,
    pub typ: &'static str,
}

pub fn is_direct_ip_access(peer: &str) -> bool {
    is_ip_str(peer) || is_domain_port_str(peer)
}

pub fn get_key() -> String {
    let key = Config::get_option("key");
    if key.is_empty() {
        config::RS_PUB_KEY.to_owned()
    } else {
        key
    }
}

pub async fn connect(
    peer: &str,
    key: &str,
    token: &str,
    conn_type: ConnType,
) -> ResultType<Connection> {
    if is_ip_str(peer) {
        let stream =
            connect_tcp_local(check_port(peer, RELAY_PORT + 1), None, CONNECT_TIMEOUT).await?;
        return Ok(Connection { stream, typ: "TCP" });
    }
    if is_domain_port_str(peer) {
        let stream = connect_tcp_local(peer, None, CONNECT_TIMEOUT).await?;
        return Ok(Connection { stream, typ: "TCP" });
    }

    let mut rendezvous_server = Config::get_rendezvous_server();
    let servers: Vec<String> = Config::get_rendezvous_servers()
        .into_iter()
        .map(|s| check_port(s, RENDEZVOUS_PORT))
        .filter(|s| s != &rendezvous_server)
        .collect();
    let mut start = Instant::now();
    let mut socket = connect_tcp(&*rendezvous_server, CONNECT_TIMEOUT).await;
    if socket.is_err() {
        for server in servers {
            socket = connect_tcp(&*server, CONNECT_TIMEOUT).await;
            if socket.is_ok() {
                rendezvous_server = server;
                break;
            }
        }
    }
    let mut socket = socket
        .with_context(|| format!("Failed to connect to rendezvous server {rendezvous_server}"))?;
    log::info!("rendezvous server: {}", rendezvous_server);
    let my_addr = socket.local_addr();
    let my_nat_type = Config::get_nat_type();
    let nat_type = NatType::from_i32(my_nat_type).unwrap_or(NatType::UNKNOWN_NAT);
    let mut signed_id_pk = Vec::new();
    let mut relay_server = String::new();
    let mut peer_addr = Config::get_any_listen_addr(true);
    let mut peer_nat_type = NatType::UNKNOWN_NAT;
    let mut is_local = false;

    if !key.is_empty() && !token.is_empty() {
        secure_tcp(&mut socket, key)
            .await
            .map_err(|e| anyhow!("Failed to secure tcp: {}", e))?;
    }

    let mut msg_out = RendezvousMessage::new();
    msg_out.set_punch_hole_request(PunchHoleRequest {
        id: peer.to_owned(),
        token: token.to_owned(),
        nat_type: nat_type.into(),
        licence_key: key.to_owned(),
        conn_type: conn_type.into(),
        version: CLIENT_VERSION.to_owned(),
        ..Default::default()
    });
    'punch_attempts: for i in 1..=3 {
        log::info!("#{} TCP punch attempt with {}, id: {}", i, my_addr, peer);
        socket.send(&msg_out).await?;
        let attempt_deadline = Instant::now() + Duration::from_millis((i * 3000) as u64);
        loop {
            let remaining = attempt_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let timeout_ms = (remaining.as_millis() as u64).max(1);
            let Some(msg_in) = get_next_nonkeyexchange_msg(&mut socket, Some(timeout_ms)).await
            else {
                break;
            };
            match msg_in.union {
                Some(rendezvous_message::Union::PunchHoleResponse(ph)) => {
                    if ph.socket_addr.is_empty() {
                        if !ph.other_failure.is_empty() {
                            bail!(ph.other_failure);
                        }
                        match ph.failure.enum_value() {
                            Ok(punch_hole_response::Failure::ID_NOT_EXIST) => {
                                bail!("ID does not exist");
                            }
                            Ok(punch_hole_response::Failure::OFFLINE) => {
                                bail!("Remote desktop is offline");
                            }
                            Ok(punch_hole_response::Failure::LICENSE_MISMATCH) => {
                                bail!("Key mismatch");
                            }
                            Ok(punch_hole_response::Failure::LICENSE_OVERUSE) => {
                                bail!("Key overuse");
                            }
                            _ => bail!("other punch hole failure"),
                        }
                    }
                    peer_nat_type = ph.nat_type();
                    is_local = ph.is_local();
                    signed_id_pk = ph.pk.into();
                    relay_server = ph.relay_server;
                    peer_addr = AddrMangle::decode(&ph.socket_addr);
                    log::info!("TCP Hole Punched {} = {}", peer, peer_addr);
                    break 'punch_attempts;
                }
                Some(rendezvous_message::Union::RelayResponse(rr)) => {
                    log::info!(
                        "relay requested from peer, time used: {:?}, relay_server: {}",
                        start.elapsed(),
                        rr.relay_server
                    );
                    start = Instant::now();
                    signed_id_pk = rr.pk().into();
                    let mut conn = create_relay(
                        peer,
                        rr.uuid,
                        rr.relay_server,
                        key,
                        conn_type,
                        my_addr.is_ipv4(),
                    )
                    .await?;
                    log::info!("{:?} used to establish Relay connection", start.elapsed());
                    secure_connection(peer, signed_id_pk, key, &mut conn).await?;
                    return Ok(Connection {
                        stream: conn,
                        typ: "Relay",
                    });
                }
                _ => {
                    log::error!("Unexpected protobuf msg received: {:?}", msg_in);
                }
            }
        }
    }
    // The punch below binds the rendezvous socket's local address again.
    drop(socket);
    if peer_addr.port() == 0 {
        bail!("Failed to connect via rendezvous server");
    }
    let time_used = start.elapsed().as_millis() as u64;
    log::info!(
        "{} ms used to punch hole, relay_server: {}, {}",
        time_used,
        relay_server,
        if is_local {
            "is_local: true".to_owned()
        } else {
            format!("nat_type: {:?}", peer_nat_type)
        }
    );
    connect_peer(
        my_addr,
        peer_addr,
        peer,
        signed_id_pk,
        &relay_server,
        &rendezvous_server,
        time_used,
        peer_nat_type,
        my_nat_type,
        is_local,
        key,
        token,
        conn_type,
    )
    .await
}

async fn connect_peer(
    local_addr: SocketAddr,
    peer: SocketAddr,
    peer_id: &str,
    signed_id_pk: Vec<u8>,
    relay_server: &str,
    rendezvous_server: &str,
    punch_time_used: u64,
    peer_nat_type: NatType,
    my_nat_type: i32,
    is_local: bool,
    key: &str,
    token: &str,
    conn_type: ConnType,
) -> ResultType<Connection> {
    const MIN: u64 = 1000;
    let mut connect_timeout = 0;
    if is_local || peer_nat_type == NatType::SYMMETRIC {
        connect_timeout = MIN;
    } else {
        if relay_server.is_empty() {
            connect_timeout = CONNECT_TIMEOUT;
        } else {
            if peer_nat_type == NatType::ASYMMETRIC {
                if my_nat_type == NatType::ASYMMETRIC as i32 {
                    connect_timeout = CONNECT_TIMEOUT;
                } else if my_nat_type == NatType::SYMMETRIC as i32 {
                    connect_timeout = MIN;
                }
            }
            if connect_timeout == 0 {
                connect_timeout = punch_time_used * 6;
            }
        }
        connect_timeout = connect_timeout.max(MIN);
    }
    log::info!("peer address: {}, timeout: {}", peer, connect_timeout);
    let start = Instant::now();
    let (mut conn, typ) = match connect_tcp_local(peer, Some(local_addr), connect_timeout).await {
        Ok(conn) => (conn, "TCP"),
        Err(e) => {
            log::info!("direct TCP connection failed: {}", e);
            if relay_server.is_empty() {
                bail!("Failed to make direct connection to remote desktop");
            }
            let conn = request_relay(
                peer_id,
                relay_server.to_owned(),
                rendezvous_server,
                !signed_id_pk.is_empty(),
                key,
                token,
                conn_type,
            )
            .await
            .map_err(|e| anyhow!("Failed to connect via relay server: {}", e))?;
            (conn, "Relay")
        }
    };
    log::info!("{:?} used to establish {typ} connection", start.elapsed());
    secure_connection(peer_id, signed_id_pk, key, &mut conn).await?;
    Ok(Connection { stream: conn, typ })
}

async fn secure_connection(
    peer_id: &str,
    signed_id_pk: Vec<u8>,
    key: &str,
    conn: &mut Stream,
) -> ResultType<()> {
    let rs_pk = get_rs_pk(if key.is_empty() {
        config::RS_PUB_KEY
    } else {
        key
    });
    let mut sign_pk = None;
    if !signed_id_pk.is_empty() {
        if let Some(rs_pk) = rs_pk {
            if let Ok((id, pk, _, _)) = decode_id_pk(&signed_id_pk, &rs_pk) {
                if id == peer_id {
                    sign_pk = Some(sign::PublicKey(pk));
                }
            }
        }
        if sign_pk.is_none() {
            log::error!("Handshake failed: invalid public key from rendezvous server");
        }
    }
    let Some(sign_pk) = sign_pk else {
        // send an empty message out in case server is setting up secure and waiting for first message
        conn.send(&Message::new()).await?;
        return Ok(());
    };
    match timeout(READ_TIMEOUT, conn.next()).await? {
        Some(res) => {
            let bytes = res?;
            if let Ok(msg_in) = Message::parse_from_bytes(&bytes) {
                if let Some(message::Union::SignedId(si)) = msg_in.union {
                    if let Ok((id, their_pk_b, _, kx_version)) = decode_id_pk(&si.id, &sign_pk) {
                        if id == peer_id {
                            let (asymmetric_value, symmetric_value, key) =
                                create_symmetric_key_msg(their_pk_b);
                            let picked = kx_version_for(kx_version);
                            let mut msg_out = Message::new();
                            msg_out.set_public_key(PublicKey {
                                asymmetric_value: asymmetric_value.clone(),
                                symmetric_value,
                                kx_version: picked,
                                ..Default::default()
                            });
                            timeout(CONNECT_TIMEOUT, conn.send(&msg_out)).await??;
                            conn.set_negotiated_key(
                                key,
                                true,
                                &KxTranscript {
                                    initiator_pk: &asymmetric_value,
                                    responder_pk: &their_pk_b,
                                    advertised: kx_version,
                                    picked,
                                },
                            )?;
                        } else {
                            log::error!("Handshake failed: sign failure");
                            conn.send(&Message::new()).await?;
                        }
                    } else {
                        // fall back to non-secure connection in case pk mismatch
                        log::info!("pk mismatch, fall back to non-secure");
                        let mut msg_out = Message::new();
                        msg_out.set_public_key(PublicKey::new());
                        conn.send(&msg_out).await?;
                    }
                } else {
                    log::error!("Handshake failed: invalid message type");
                    conn.send(&Message::new()).await?;
                }
            } else {
                log::error!("Handshake failed: invalid message format");
                conn.send(&Message::new()).await?;
            }
        }
        None => {
            bail!("Reset by the peer");
        }
    }
    Ok(())
}

async fn request_relay(
    peer: &str,
    relay_server: String,
    rendezvous_server: &str,
    secure: bool,
    key: &str,
    token: &str,
    conn_type: ConnType,
) -> ResultType<Stream> {
    let mut succeed = false;
    let mut uuid = String::new();
    let mut ipv4 = true;
    for i in 1..=3 {
        // use different socket due to current hbbs implementation requiring different nat address for each attempt
        let mut socket = connect_tcp(rendezvous_server, CONNECT_TIMEOUT)
            .await
            .with_context(|| "Failed to connect to rendezvous server")?;
        if !key.is_empty() && !token.is_empty() {
            secure_tcp(&mut socket, key).await?;
        }
        ipv4 = socket.local_addr().is_ipv4();
        let mut msg_out = RendezvousMessage::new();
        uuid = Uuid::new_v4().to_string();
        log::info!(
            "#{} request relay attempt, id: {}, uuid: {}, relay_server: {}, secure: {}",
            i,
            peer,
            uuid,
            relay_server,
            secure,
        );
        msg_out.set_request_relay(RequestRelay {
            id: peer.to_owned(),
            token: token.to_owned(),
            uuid: uuid.clone(),
            relay_server: relay_server.clone(),
            secure,
            ..Default::default()
        });
        socket.send(&msg_out).await?;
        if let Some(msg_in) = get_next_nonkeyexchange_msg(&mut socket, Some(CONNECT_TIMEOUT)).await
        {
            if let Some(rendezvous_message::Union::RelayResponse(rs)) = msg_in.union {
                if !rs.refuse_reason.is_empty() {
                    bail!(rs.refuse_reason);
                }
                succeed = true;
                break;
            }
        }
    }
    if !succeed {
        bail!("Timeout");
    }
    create_relay(peer, uuid, relay_server, key, conn_type, ipv4).await
}

async fn create_relay(
    peer: &str,
    uuid: String,
    relay_server: String,
    key: &str,
    conn_type: ConnType,
    ipv4: bool,
) -> ResultType<Stream> {
    check_relay_uuid(&uuid)?;
    let relay_server = check_port(relay_server, RELAY_PORT);
    let mut conn = connect_tcp(ipv4_to_ipv6(relay_server, ipv4), CONNECT_TIMEOUT)
        .await
        .with_context(|| "Failed to connect to relay server")?;
    let mut msg_out = RendezvousMessage::new();
    msg_out.set_request_relay(RequestRelay {
        licence_key: key.to_owned(),
        id: peer.to_owned(),
        uuid,
        conn_type: conn_type.into(),
        ..Default::default()
    });
    conn.send(&msg_out).await?;
    Ok(conn)
}

/// A relay uuid arrives from the network and is sent on to the relay address, so bound what it
/// may carry.
fn check_relay_uuid(uuid: &str) -> ResultType<()> {
    if uuid.is_empty()
        || uuid.len() > 128
        || !uuid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        bail!("invalid relay uuid (length {})", uuid.len());
    }
    Ok(())
}

async fn get_next_nonkeyexchange_msg(
    conn: &mut Stream,
    timeout: Option<u64>,
) -> Option<RendezvousMessage> {
    let timeout = timeout.unwrap_or(READ_TIMEOUT);
    for _ in 0..2 {
        if let Some(Ok(bytes)) = conn.next_timeout(timeout).await {
            if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&bytes) {
                match &msg_in.union {
                    Some(rendezvous_message::Union::KeyExchange(_)) => {
                        continue;
                    }
                    _ => {
                        return Some(msg_in);
                    }
                }
            }
        }
        break;
    }
    None
}

/// The rendezvous server's key exchange, tolerating a server from before it.
async fn secure_tcp(conn: &mut Stream, key: &str) -> ResultType<()> {
    let Some(rs_pk) = get_rs_pk(key) else {
        bail!("Handshake failed: invalid public key from rendezvous server");
    };
    let Some(Ok(bytes)) = timeout(READ_TIMEOUT, conn.next()).await? else {
        return Ok(());
    };
    let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&bytes) else {
        return Ok(());
    };
    let Some(rendezvous_message::Union::KeyExchange(ex)) = msg_in.union else {
        return Ok(());
    };
    if ex.keys.len() != 1 {
        bail!("Handshake failed: invalid key exchange message");
    }
    let their_pk_b = sign::verify(&ex.keys[0], &rs_pk)
        .map_err(|_| anyhow!("Signature mismatch in key exchange"))?;
    let their_pk_b = get_pk(&their_pk_b).context("Wrong their public length in key exchange")?;
    if their_pk_b[31] & 0x80 != 0 || !ex.signed_params.is_empty() {
        let params = sign::verify(&ex.signed_params, &rs_pk)
            .ok()
            .and_then(|signed| {
                let params = signed.strip_prefix(KX_PARAMS_DOMAIN)?;
                KxParams::parse_from_bytes(params).ok()
            })
            .ok_or_else(|| anyhow!("Missing or invalid signed key exchange parameters"))?;
        if params.pk[..] != their_pk_b[..] || params.version != ex.version {
            bail!("Key exchange version or public key does not match its signature");
        }
    }
    let (asymmetric_value, symmetric_value, key) = create_symmetric_key_msg(their_pk_b);
    let picked = kx_version_for(ex.version);
    let mut msg_out = RendezvousMessage::new();
    msg_out.set_key_exchange(KeyExchange {
        keys: vec![asymmetric_value.clone(), symmetric_value],
        version: picked,
        ..Default::default()
    });
    timeout(CONNECT_TIMEOUT, conn.send(&msg_out)).await??;
    conn.set_negotiated_key(
        key,
        true,
        &KxTranscript {
            initiator_pk: &asymmetric_value,
            responder_pk: &their_pk_b,
            advertised: ex.version,
            picked,
        },
    )?;
    Ok(())
}

fn get_pk(pk: &[u8]) -> Option<[u8; 32]> {
    pk.try_into().ok()
}

fn get_rs_pk(str_base64: &str) -> Option<sign::PublicKey> {
    let pk = STANDARD.decode(str_base64).ok()?;
    get_pk(&pk).map(sign::PublicKey)
}

/// The id, public key, DTLS fingerprint and key exchange version the signer signed.
fn decode_id_pk(
    signed: &[u8],
    key: &sign::PublicKey,
) -> ResultType<(String, [u8; 32], String, u32)> {
    let res = IdPk::parse_from_bytes(
        &sign::verify(signed, key).map_err(|_| anyhow!("Signature mismatch"))?,
    )?;
    if let Some(pk) = get_pk(&res.pk) {
        Ok((res.id, pk, res.dtls_fingerprint, res.kx_version))
    } else {
        bail!("Wrong their public length");
    }
}

fn create_symmetric_key_msg(their_pk_b: [u8; 32]) -> (Bytes, Bytes, secretbox::Key) {
    let their_pk_b = box_::PublicKey(their_pk_b);
    let (our_pk_b, out_sk_b) = box_::gen_keypair();
    let key = secretbox::gen_key();
    let nonce = box_::Nonce([0u8; box_::NONCEBYTES]);
    let sealed_key = box_::seal(&key.0, &nonce, &their_pk_b, &out_sk_b);
    (Vec::from(our_pk_b.0).into(), sealed_key.into(), key)
}
