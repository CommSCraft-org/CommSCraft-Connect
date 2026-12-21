//! One TURN allocation over UDP with either protocol: MS-TURN at Skype for Business, TURN after
//! RFC 8656 where a CommsCraft server announces it (`media.turn_rfc8656` in its
//! `/.well-known/commscraft`, SR-86). The media layer drives both with the same calls.

use std::net::SocketAddr;

use crate::{rfc8656, Client, Event, Wire};

pub enum UdpClient {
    Ms(Client),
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
    pub fn is_rfc8656(&self) -> bool {
        matches!(self, UdpClient::Rfc(_))
    }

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

    pub fn close(&mut self, now: u64) -> Option<Wire> {
        match self {
            UdpClient::Ms(c) => c.close(now),
            UdpClient::Rfc(c) => c.close(now),
        }
    }

    pub fn on_tick(&mut self, now: u64) -> (Vec<Wire>, Vec<Event>) {
        match self {
            UdpClient::Ms(c) => c.on_tick(now),
            UdpClient::Rfc(c) => c.on_tick(now),
        }
    }

    pub fn on_packet(&mut self, p: &[u8], now: u64) -> (Vec<Wire>, Vec<Event>) {
        match self {
            UdpClient::Ms(c) => c.on_packet(p, now),
            UdpClient::Rfc(c) => c.on_packet(p, now),
        }
    }

    pub fn relayed(&self) -> Option<SocketAddr> {
        match self {
            UdpClient::Ms(c) => c.relayed(),
            UdpClient::Rfc(c) => c.relayed(),
        }
    }

    pub fn bandwidth(&self) -> Option<u32> {
        match self {
            UdpClient::Ms(c) => c.bandwidth(),
            UdpClient::Rfc(c) => c.bandwidth(),
        }
    }
}
