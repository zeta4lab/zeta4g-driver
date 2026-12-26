// Copyright 2026 Zeta4Lab
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Bolt protocol connection for client-side use.
//!
//! Handles TCP connection, handshake, and message framing.

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::{rustls::pki_types::ServerName, TlsConnector};
use tokio_util::codec::{Decoder, Encoder};

use crate::bolt::codec::BoltResponseCodec;
use crate::bolt::handshake::{HandshakeError, BOLT_MAGIC, HANDSHAKE_RESPONSE_SIZE, HANDSHAKE_SIZE};
use crate::bolt::{BoltError, BoltRequest, BoltResponse, BoltResult, BoltVersion};

use super::PROPOSALS;

/// Bolt connection state
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoltConnectionState {
    /// Just created, not connected
    Disconnected,
    /// TCP connected, not handshaked
    Connected,
    /// Handshake completed
    Ready,
    /// Connection failed
    Failed,
    /// Closed
    Closed,
}

trait BoltStream: AsyncRead + AsyncWrite + Unpin + Send + Sync {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + Sync> BoltStream for T {}

/// Client-side Bolt connection.
///
/// Manages TCP connection, performs handshake, and handles message framing.
pub struct BoltConnection {
    /// All Bolt I/O goes through the same plaintext or verified TLS stream.
    stream: Box<dyn BoltStream>,
    /// Response codec (decodes responses, encodes requests)
    codec: BoltResponseCodec,
    /// Read buffer
    read_buffer: BytesMut,
    /// Write buffer
    write_buffer: BytesMut,
    /// Negotiated protocol version
    protocol_version: Option<BoltVersion>,
    /// Connection state
    state: BoltConnectionState,
    /// Server address
    address: String,
}

impl BoltConnection {
    /// Connect over plaintext TCP to a host:port. For TLS use [`crate::Driver`].
    pub async fn connect(address: &str) -> BoltResult<Self> {
        Self::connect_transport(address, None).await
    }

    pub(super) async fn connect_transport(
        address: &str,
        tls: Option<(&TlsConnector, &str)>,
    ) -> BoltResult<Self> {
        let stream = TcpStream::connect(address).await.map_err(|e| {
            BoltError::Connection(format!("Failed to connect to {}: {}", address, e))
        })?;

        // Enable TCP nodelay for lower latency
        stream.set_nodelay(true).ok();
        let stream: Box<dyn BoltStream> = match tls {
            None => Box::new(stream),
            Some((connector, host)) => {
                // Verify against the URI host, never its resolved address.
                let name = ServerName::try_from(host.to_owned())
                    .map_err(|_| BoltError::Connection("Invalid TLS server name".into()))?;
                let tls_stream = connector
                    .connect(name, stream)
                    .await
                    .map_err(|e| BoltError::Connection(format!("TLS handshake failed: {e}")))?;
                Box::new(tls_stream)
            }
        };

        Ok(Self {
            stream,
            codec: BoltResponseCodec::new(),
            read_buffer: BytesMut::with_capacity(8192),
            write_buffer: BytesMut::with_capacity(8192),
            protocol_version: None,
            state: BoltConnectionState::Connected,
            address: address.to_string(),
        })
    }

    /// Perform Bolt handshake.
    ///
    /// Sends magic number and version proposals, receives negotiated version.
    pub async fn handshake(&mut self) -> BoltResult<BoltVersion> {
        self.handshake_with(PROPOSALS).await
    }

    pub(super) async fn handshake_with(&mut self, offers: [[u8; 4]; 4]) -> BoltResult<BoltVersion> {
        if self.state != BoltConnectionState::Connected {
            return Err(BoltError::Protocol(format!(
                "Cannot handshake in state {:?}",
                self.state
            )));
        }

        // I/O failure, cancellation or a rejected selection leaves the
        // stream unusable. Only a complete, offered selection makes it ready.
        self.state = BoltConnectionState::Failed;
        let mut request = [0; HANDSHAKE_SIZE];
        request[..4].copy_from_slice(&BOLT_MAGIC);
        for (slot, offer) in request[4..].chunks_exact_mut(4).zip(offers) {
            slot.copy_from_slice(&offer);
        }
        self.stream.write_all(&request).await?;
        self.stream.flush().await?;
        let mut response = [0; HANDSHAKE_RESPONSE_SIZE];
        self.stream.read_exact(&mut response).await?;
        if response == [0; 4] {
            return Err(HandshakeError::NoCompatibleVersion.into());
        }
        let version = BoltVersion::from_bytes(response)
            .filter(|v| offers.iter().any(|offer| v.offered_by(*offer)))
            .ok_or_else(|| BoltError::UnsupportedVersion(u32::from_be_bytes(response)))?;
        self.protocol_version = Some(version);
        self.state = BoltConnectionState::Ready;
        Ok(version)
    }

    /// Send a Bolt request message.
    pub async fn send(&mut self, request: BoltRequest) -> BoltResult<()> {
        if self.state != BoltConnectionState::Ready {
            return Err(BoltError::Protocol(format!(
                "Cannot send in state {:?}",
                self.state
            )));
        }

        // Encode request
        self.write_buffer.clear();
        self.codec
            .encode(request, &mut self.write_buffer)
            .map_err(|e| BoltError::Protocol(format!("Encode failed: {}", e)))?;

        // Send
        self.stream
            .write_all(&self.write_buffer)
            .await
            .map_err(|e| BoltError::Connection(format!("Send failed: {}", e)))?;

        self.stream
            .flush()
            .await
            .map_err(|e| BoltError::Connection(format!("Flush failed: {}", e)))?;

        Ok(())
    }

    /// Receive a Bolt response message.
    pub async fn recv(&mut self) -> BoltResult<BoltResponse> {
        if self.state != BoltConnectionState::Ready {
            return Err(BoltError::Protocol(format!(
                "Cannot receive in state {:?}",
                self.state
            )));
        }

        loop {
            // Try to decode from existing buffer
            if let Some(response) = self.codec.decode(&mut self.read_buffer)? {
                return Ok(response);
            }

            // Need more data
            let n = self
                .stream
                .read_buf(&mut self.read_buffer)
                .await
                .map_err(|e| BoltError::Connection(format!("Read failed: {}", e)))?;

            if n == 0 {
                self.state = BoltConnectionState::Closed;
                return Err(BoltError::Connection(
                    "Connection closed by server".to_string(),
                ));
            }
        }
    }

    /// Send a request and receive a single response.
    pub async fn request(&mut self, request: BoltRequest) -> BoltResult<BoltResponse> {
        self.send(request).await?;
        self.recv().await
    }

    /// Close the connection gracefully.
    pub async fn close(&mut self) -> BoltResult<()> {
        if self.state == BoltConnectionState::Ready {
            // Send GOODBYE
            let _ = self.send(BoltRequest::Goodbye).await;
        }

        self.state = BoltConnectionState::Closed;
        let _ = self.stream.shutdown().await;

        Ok(())
    }

    /// Get the negotiated protocol version.
    pub fn protocol_version(&self) -> Option<BoltVersion> {
        self.protocol_version
    }

    /// Get the connection state.
    pub fn state(&self) -> BoltConnectionState {
        self.state
    }

    /// Get the server address.
    pub fn address(&self) -> &str {
        &self.address
    }

    /// Check if connection is ready for messages.
    pub fn is_ready(&self) -> bool {
        self.state == BoltConnectionState::Ready
    }
}

impl std::fmt::Debug for BoltConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoltConnection")
            .field("address", &self.address)
            .field("state", &self.state)
            .field("protocol_version", &self.protocol_version)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_connection_state() {
        assert_ne!(BoltConnectionState::Connected, BoltConnectionState::Ready);
        assert_eq!(
            BoltConnectionState::Disconnected,
            BoltConnectionState::Disconnected
        );
    }

    #[tokio::test]
    async fn rejects_known_version_outside_offer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut conn = BoltConnection::connect(&listener.local_addr().unwrap().to_string())
            .await
            .unwrap();
        let (result, ()) = tokio::join!(
            conn.handshake_with([[0, 0, 0, 5], [0; 4], [0; 4], [0; 4]]),
            async {
                let (mut peer, _) = listener.accept().await.unwrap();
                peer.read_exact(&mut [0; 20]).await.unwrap();
                peer.write_all(&[0, 0, 4, 4]).await.unwrap();
            }
        );
        assert!(matches!(result, Err(BoltError::UnsupportedVersion(0x0404))));
        assert_eq!(conn.state(), BoltConnectionState::Failed);
    }
}
