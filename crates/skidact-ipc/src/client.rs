use std::path::Path;
use std::time::Duration;

use bytes::Bytes;
use skidact_wire::{encode_bind_pub, encode_sub_req, FrameHeader, FrameKind, TopicId};
use tokio::io::AsyncWriteExt;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::UnixStream;

use crate::codec::{write_frame, FrameReader};
use crate::IpcError;

/// Async client for the `skidact` 24-byte framed bus.
pub struct Client {
    rx: OwnedReadHalf,
    tx: OwnedWriteHalf,
    reader: FrameReader,
    next_seq: u64,
}

impl Client {
    pub async fn connect_unix(path: &Path) -> Result<Self, IpcError> {
        let (rx, tx) = UnixStream::connect(path).await?.into_split();
        Ok(Self {
            rx,
            tx,
            reader: FrameReader::new(),
            next_seq: 1,
        })
    }

    async fn ctrl_ack(
        &mut self,
        kind: FrameKind,
        topic_id: TopicId,
        payload: &[u8],
    ) -> Result<TopicId, IpcError> {
        let seq = self.next_seq;
        self.next_seq += 1;
        let hdr = FrameHeader::ctrl(kind, topic_id, seq, payload.len() as u32);
        write_frame(&mut self.tx, &hdr, payload).await?;
        self.tx.flush().await?;
        let (ack, _) = self
            .reader
            .read_frame(&mut self.rx, Duration::from_secs(5))
            .await?
            .ok_or(IpcError::Unauthorized)?;
        if ack.kind != FrameKind::Ack || ack.seq != seq {
            return Err(IpcError::Protocol(format!(
                "unexpected reply {:?}",
                ack.kind
            )));
        }
        Ok(ack.topic_id)
    }

    pub async fn auth(&mut self, ticket_bytes: &[u8]) -> Result<(), IpcError> {
        let _ = self
            .ctrl_ack(FrameKind::Auth, TopicId::CONTROL, ticket_bytes)
            .await?;
        Ok(())
    }

    pub async fn bind_pub(&mut self, topic: &str) -> Result<TopicId, IpcError> {
        let mut buf = [0u8; 65];
        let n = encode_bind_pub(topic, &mut buf)?;
        self.ctrl_ack(
            FrameKind::BindPub,
            TopicId::CONTROL,
            buf.get(..n).unwrap_or(&[]),
        )
        .await
    }

    pub async fn subscribe(&mut self, topic: &str, since_ms: u64) -> Result<TopicId, IpcError> {
        let mut buf = [0u8; 73];
        let n = encode_sub_req(topic, since_ms, &mut buf)?;
        self.ctrl_ack(
            FrameKind::Sub,
            TopicId::CONTROL,
            buf.get(..n).unwrap_or(&[]),
        )
        .await
    }

    pub async fn unsubscribe(&mut self, topic_id: TopicId) -> Result<(), IpcError> {
        let _ = self.ctrl_ack(FrameKind::Unsub, topic_id, &[]).await?;
        Ok(())
    }

    pub async fn publish(
        &mut self,
        topic_id: TopicId,
        flags: u16,
        payload: &[u8],
    ) -> Result<(), IpcError> {
        let hdr = FrameHeader {
            kind: FrameKind::Data,
            flags,
            ext_len: 0,
            topic_id,
            payload_len: payload.len() as u32,
            seq: 0,
        };
        write_frame(&mut self.tx, &hdr, payload).await?;
        self.tx.flush().await?;
        Ok(())
    }

    pub async fn recv(&mut self) -> Result<Option<(FrameHeader, Bytes)>, IpcError> {
        self.reader
            .read_frame(&mut self.rx, Duration::from_secs(30))
            .await
    }
}
