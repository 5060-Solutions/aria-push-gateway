//! Active and recently ended calls, kept in the gateway's database so they
//! survive a restart of the process.
//!
//! Writes go through a queue to one writer task, so a slow or broken database
//! never delays a call; a failed write is logged and the call goes on. A row
//! holds the call's session description (with its SRTP keys), so it is deleted
//! when the call ends and is never logged.

use std::net::SocketAddr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};

use crate::db::Database;
use crate::handoff::{CallOwner, Dialog, TransferTrack};
use crate::sip::message::Originate;

/// How long an ended call keeps answering `ended` on `/status`.
pub const ENDED_RETENTION_SECS: i64 = 120;

/// Everything needed to carry on an active call's dialog after a restart.
#[derive(Clone, Serialize, Deserialize)]
pub struct SavedCall {
    pub token: String,
    pub call_id: String,
    pub owner: CallOwner,
    pub created_at: DateTime<Utc>,
    /// The SIP account the call belongs to; its password stays in the
    /// device table.
    pub sip_username: String,
    pub sip_domain: String,
    pub transport: String,
    /// The address the PBX sends this dialog's requests to.
    pub local_addr: SocketAddr,
    pub pbx_addr: SocketAddr,
    pub dialog: Dialog,
    pub local_cseq: u32,
    pub local_sdp: String,
    /// A description sent to the PBX that no answer has settled yet.
    pub offered_sdp: Option<String>,
    pub contact: String,
    pub originate: Option<Originate>,
    pub originate_refer: Option<Originate>,
    pub invite_branch: Option<String>,
    /// CSeq of the 2xx still waiting for its ACK.
    pub awaiting_ack: Option<u32>,
    pub last_2xx: Option<(u32, String)>,
    pub reinvite_ack: Option<(u32, String)>,
    pub transfer_pending: bool,
    pub transfer: TransferTrack,
    /// The call's media went through this process, so it died with it.
    pub relayed: bool,
    /// The call is over and a BYE with this CSeq is owed to the PBX. Such a
    /// record keeps no session.
    pub owed_bye: Option<OwedBye>,
    /// The name the PBX's certificate was checked against on the connection
    /// the call was set up on (TLS), used for every later one.
    pub tls_name: Option<String>,
}

/// A recently ended call, as `/status` reports it.
/// A BYE not yet done with.
#[derive(Clone, Copy, Serialize, Deserialize)]
pub struct OwedBye {
    pub cseq: u32,
    /// When the call was hung up.
    pub since: chrono::DateTime<chrono::Utc>,
}

impl SavedCall {
    /// This call, over but for a BYE with `cseq`: what is kept of it names
    /// the dialog and no session.
    pub fn owing_bye(mut self, cseq: u32) -> Self {
        self.owed_bye = Some(OwedBye {
            cseq,
            since: chrono::Utc::now(),
        });
        self.local_cseq = cseq;
        self.local_sdp.clear();
        self.offered_sdp = None;
        self.last_2xx = None;
        self.reinvite_ack = None;
        self.awaiting_ack = None;
        self
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SavedEnded {
    pub reason: String,
    pub ended_at: DateTime<Utc>,
    pub owner: CallOwner,
    pub originate_refer: Option<Originate>,
    pub cancel_reason: Option<String>,
    /// Who answered a call answered elsewhere. Absent in a row an older
    /// gateway wrote.
    #[serde(default)]
    pub answered_by_name: Option<String>,
    #[serde(default)]
    pub answered_by_number: Option<String>,
}

enum Op {
    Save(Box<SavedCall>),
    /// Remove `call_id`'s row (if any) and record its tokens as ended.
    End {
        call_id: Option<String>,
        ended: Vec<(String, SavedEnded)>,
    },
    Flush(oneshot::Sender<()>),
}

/// The write queue in front of the database.
#[derive(Clone)]
pub struct CallStore {
    tx: mpsc::UnboundedSender<Op>,
}

impl CallStore {
    pub fn new(db: Database) -> Self {
        let (tx, mut rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Some(op) = rx.recv().await {
                match op {
                    Op::Save(call) => save(&db, &call).await,
                    Op::End { call_id, ended } => end(&db, call_id.as_deref(), &ended).await,
                    Op::Flush(done) => {
                        let _ = done.send(());
                    }
                }
            }
        });
        Self { tx }
    }

    pub fn save(&self, call: SavedCall) {
        let _ = self.tx.send(Op::Save(Box::new(call)));
    }

    pub fn end(&self, call_id: Option<String>, ended: Vec<(String, SavedEnded)>) {
        let _ = self.tx.send(Op::End { call_id, ended });
    }

    /// Wait until everything queued so far has been written.
    pub async fn flush(&self) {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(Op::Flush(tx)).is_ok() {
            let _ = rx.await;
        }
    }
}

async fn save(db: &Database, call: &SavedCall) {
    let result = async {
        let data = serde_json::to_string(call)?;
        db.save_call(&call.call_id, &data).await
    };
    if let Err(e) = result.await {
        tracing::error!(call_id = %call.call_id, "Failed to save call state: {e}");
    }
}

async fn end(db: &Database, call_id: Option<&str>, ended: &[(String, SavedEnded)]) {
    let result = async {
        let rows = ended
            .iter()
            .map(|(token, info)| {
                Ok((
                    token.as_str(),
                    serde_json::to_string(info)?,
                    info.ended_at.timestamp(),
                ))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let cutoff = Utc::now().timestamp() - ENDED_RETENTION_SECS;
        db.end_call(call_id, &rows, cutoff).await
    };
    if let Err(e) = result.await {
        tracing::error!(
            call_id = call_id.unwrap_or("none"),
            "Failed to record the end of a call: {e}"
        );
    }
}
