//! One TURN allocation over UDP with either protocol: MS-TURN at Skype for Business, TURN after
//! RFC 8656 where a CommSCraft Core announces it (`media.turn_rfc8656` in its
//! `/.well-known/commscraft`, SR-86). The media layer drives both with the same calls.

use std::net::SocketAddr;

use crate::{rfc8656, Client, Event, Wire};

/// A TURN client over UDP: MS-TURN or RFC 8656.
pub enum UdpClient {
    /// MS-TURN.
    Ms(Client),
    /// RFC 8656.
    Rfc(rfc8656::Client),
}

impl std::fmt::Debug for UdpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UdpClient::Ms(c) => c.fmt(f),
            UdpClient::Rfc(c) => c.fmt(f),
        }
    }
}

impl UdpClient {
    /// Whether it speaks RFC 8656.
    pub fn is_rfc8656(&self) -> bool {
        matches!(self, UdpClient::Rfc(_))
    }

    /// The first Allocate. `now` in milliseconds.
    pub fn start(&mut self, now: u64) -> Option<Wire> {
        match self {
            UdpClient::Ms(c) => c.start(now),
            UdpClient::Rfc(c) => c.start(now),
        }
    }

    /// RFC 8656 over a TLS stream (§3.1); MS-TURN UDP clients stay datagram clients.
    pub fn set_stream(&mut self) {
        if let UdpClient::Rfc(c) = self {
            c.set_stream();
        }
    }

    /// Asks for one address family only (1 IPv4, 2 IPv6). Without it MS-TURN asks for both, RFC
    /// 8656 for none (the server's default, IPv4).
    pub fn set_family(&mut self, family: Option<u8>) {
        match self {
            UdpClient::Ms(c) => c.set_family(family),
            UdpClient::Rfc(c) => c.set_family(family),
        }
    }

    /// Data to a peer: MS-TURN Send, or (RFC 8656) CreatePermission first and a Send
    /// indication or ChannelData.
    pub fn send(&mut self, peer: SocketAddr, data: &[u8]) -> Vec<Wire> {
        match self {
            UdpClient::Ms(c) => c.send(peer, data).into_iter().collect(),
            UdpClient::Rfc(c) => c.send(peer, data),
        }
    }

    /// Raw data to the active destination.
    pub fn send_raw(&self, data: &[u8]) -> Option<Wire> {
        match self {
            UdpClient::Ms(c) => c.send_raw(data),
            UdpClient::Rfc(c) => c.send_raw(data),
        }
    }

    /// MS-TURN Set Active Destination, or an RFC 8656 channel binding.
    pub fn set_active(&mut self, peer: SocketAddr, now: u64) -> Option<Wire> {
        match self {
            UdpClient::Ms(c) => c.set_active(peer, now),
            UdpClient::Rfc(c) => c.set_active(peer, now),
        }
    }

    /// Bandwidth admission control exists in MS-TURN only ([MS-TURNBWM]).
    pub fn bac(
        &mut self,
        build: impl FnOnce(&[u8; 16]) -> Vec<(u16, Vec<u8>)>,
        now: u64,
    ) -> Option<Wire> {
        match self {
            UdpClient::Ms(c) => c.bac(build, now),
            UdpClient::Rfc(_) => None,
        }
    }

    /// Ends the allocation.
    pub fn close(&mut self, now: u64) -> Option<Wire> {
        match self {
            UdpClient::Ms(c) => c.close(now),
            UdpClient::Rfc(c) => c.close(now),
        }
    }

    /// Retransmissions and refreshes.
    pub fn on_tick(&mut self, now: u64) -> (Vec<Wire>, Vec<Event>) {
        match self {
            UdpClient::Ms(c) => c.on_tick(now),
            UdpClient::Rfc(c) => c.on_tick(now),
        }
    }

    /// One packet from the server.
    pub fn on_packet(&mut self, p: &[u8], now: u64) -> (Vec<Wire>, Vec<Event>) {
        match self {
            UdpClient::Ms(c) => c.on_packet(p, now),
            UdpClient::Rfc(c) => c.on_packet(p, now),
        }
    }

    /// The relayed address, once allocated.
    pub fn relayed(&self) -> Option<SocketAddr> {
        match self {
            UdpClient::Ms(c) => c.relayed(),
            UdpClient::Rfc(c) => c.relayed(),
        }
    }

    /// The allocation's peak bandwidth in kbit/s, if the server named one.
    pub fn bandwidth(&self) -> Option<u32> {
        match self {
            UdpClient::Ms(c) => c.bandwidth(),
            UdpClient::Rfc(c) => c.bandwidth(),
        }
    }
}
