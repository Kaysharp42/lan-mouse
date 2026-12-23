//! Text clipboard sharing.
//!
//! The clipboard follows the cursor: a device that is about to receive
//! input asks the sending device for its clipboard
//! ([`ProtoEvent::ClipboardRequest`]), and when control returns, the
//! sending device asks for the clipboard of the device it left. The
//! answer is a series of [`ClipboardChunk`]s over the same DTLS
//! connection. Contents are only sent when they changed since the last
//! exchange with that peer, so moving back and forth does not overwrite
//! clipboard contents that are not text (e.g. images).
//!
//! [`ProtoEvent::ClipboardRequest`]: lan_mouse_proto::ProtoEvent::ClipboardRequest

use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    fmt::Display,
    hash::{DefaultHasher, Hash, Hasher},
    rc::Rc,
    sync::{Arc, mpsc},
    thread,
    time::{Duration, SystemTime},
};

use lan_mouse_proto::{
    ClipboardAssembler, ClipboardChunk, MAX_CLIPBOARD_SIZE, ProtoEvent, clipboard_chunks,
};
use tokio::{sync::oneshot, task::spawn_local};
use webrtc_util::Conn;

/// chunks sent back to back before pausing, so that bursts do not
/// overflow the receiver's socket buffer
const CHUNKS_PER_BURST: usize = 16;

enum Request {
    Get(oneshot::Sender<Option<String>>),
    Set(String),
}

/// Access to the local clipboard.
///
/// Clipboard APIs block (on Wayland and X11 reading means a round trip
/// to the application owning the selection), and on X11 the process
/// that set the clipboard has to keep serving it. Both are handled by a
/// dedicated thread owning the [`arboard::Clipboard`].
#[derive(Clone)]
pub(crate) struct Clipboard {
    enabled: Rc<Cell<bool>>,
    next_transfer_id: Rc<Cell<u32>>,
    tx: mpsc::Sender<Request>,
}

impl Clipboard {
    pub(crate) fn new(enabled: bool) -> Self {
        let (tx, rx) = mpsc::channel();
        thread::Builder::new()
            .name("clipboard".into())
            .spawn(move || clipboard_thread(rx))
            .expect("failed to spawn clipboard thread");
        // random-ish start, so transfer ids do not repeat across restarts
        let seed = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or_default();
        Self {
            enabled: Rc::new(Cell::new(enabled)),
            next_transfer_id: Rc::new(Cell::new(seed)),
            tx,
        }
    }

    pub(crate) fn enabled(&self) -> bool {
        self.enabled.get()
    }

    pub(crate) fn set_enabled(&self, enabled: bool) {
        if self.enabled.replace(enabled) != enabled {
            log::info!(
                "clipboard sharing {}",
                if enabled { "enabled" } else { "disabled" }
            );
        }
    }

    async fn get_text(&self) -> Option<String> {
        let (tx, rx) = oneshot::channel();
        self.tx.send(Request::Get(tx)).ok()?;
        rx.await.ok().flatten()
    }

    fn set_text(&self, text: String) {
        let _ = self.tx.send(Request::Set(text));
    }

    fn next_transfer_id(&self) -> u32 {
        let id = self.next_transfer_id.get();
        self.next_transfer_id.set(id.wrapping_add(1));
        id
    }
}

fn clipboard_thread(rx: mpsc::Receiver<Request>) {
    // created on first use, so nothing touches the clipboard while
    // sharing is disabled
    let mut clipboard: Option<arboard::Clipboard> = None;
    for request in rx {
        if clipboard.is_none() {
            match arboard::Clipboard::new() {
                Ok(c) => clipboard = Some(c),
                Err(e) => log::warn!("clipboard not available: {e}"),
            }
        }
        let Some(cb) = clipboard.as_mut() else {
            if let Request::Get(reply) = request {
                let _ = reply.send(None);
            }
            continue;
        };
        match request {
            Request::Get(reply) => {
                let text = match cb.get_text() {
                    Ok(text) => Some(text),
                    // clipboard empty or not text
                    Err(arboard::Error::ContentNotAvailable) => None,
                    Err(e) => {
                        log::warn!("failed to read clipboard: {e}");
                        clipboard = None;
                        None
                    }
                };
                let _ = reply.send(text);
            }
            Request::Set(text) => {
                if let Err(e) = cb.set_text(text) {
                    log::warn!("failed to set clipboard: {e}");
                    clipboard = None;
                }
            }
        }
    }
}

/// Clipboard exchange with the peers of one side of the connection,
/// identified by `P` (client handle for outgoing connections, address
/// for incoming ones).
pub(crate) struct ClipboardSync<P> {
    clipboard: Clipboard,
    /// hash of the contents last sent to / received from each peer
    last_synced: RefCell<HashMap<P, u64>>,
    assemblers: RefCell<HashMap<P, ClipboardAssembler>>,
}

impl<P: Copy + Eq + Hash + Display + 'static> ClipboardSync<P> {
    pub(crate) fn new(clipboard: Clipboard) -> Rc<Self> {
        Rc::new(Self {
            clipboard,
            last_synced: Default::default(),
            assemblers: Default::default(),
        })
    }

    pub(crate) fn enabled(&self) -> bool {
        self.clipboard.enabled()
    }

    /// Answer a [`ProtoEvent::ClipboardRequest`] from `peer` by sending
    /// the local clipboard text over `conn`, unless it is unchanged.
    pub(crate) fn send_to(self: &Rc<Self>, peer: P, conn: Arc<dyn Conn + Send + Sync>) {
        if !self.enabled() {
            return;
        }
        let this = self.clone();
        spawn_local(async move { this.send_text(peer, conn).await });
    }

    async fn send_text(&self, peer: P, conn: Arc<dyn Conn + Send + Sync>) {
        let Some(text) = self.clipboard.get_text().await else {
            return;
        };
        if text.is_empty() {
            return;
        }
        if text.len() > MAX_CLIPBOARD_SIZE {
            log::warn!(
                "not sharing clipboard with {peer}: {} bytes exceeds the limit of {MAX_CLIPBOARD_SIZE}",
                text.len()
            );
            return;
        }
        let hash = hash(&text);
        // recorded before sending so concurrent requests don't send twice
        if self.last_synced.borrow_mut().insert(peer, hash) == Some(hash) {
            log::debug!("clipboard unchanged, not sending to {peer}");
            return;
        }

        let id = self.clipboard.next_transfer_id();
        for (i, chunk) in clipboard_chunks(id, text.as_bytes()).enumerate() {
            if i > 0 && i % CHUNKS_PER_BURST == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            if let Err(e) = conn.send(&chunk.encode()).await {
                log::warn!("failed to send clipboard to {peer}: {e}");
                self.last_synced.borrow_mut().remove(&peer);
                return;
            }
        }
        log::info!("sent clipboard ({} bytes) to {peer}", text.len());
    }

    /// Handle a chunk of `peer`'s clipboard. Sets the local clipboard
    /// once the contents are complete.
    pub(crate) fn receive(&self, peer: P, chunk: ClipboardChunk) {
        if !self.enabled() {
            return;
        }
        let result = self
            .assemblers
            .borrow_mut()
            .entry(peer)
            .or_default()
            .push(chunk);
        let data = match result {
            Ok(Some(data)) => data,
            Ok(None) => return,
            Err(e) => return log::warn!("clipboard from {peer}: {e}"),
        };
        match String::from_utf8(data) {
            Ok(text) => {
                log::info!("received clipboard ({} bytes) from {peer}", text.len());
                self.last_synced.borrow_mut().insert(peer, hash(&text));
                self.clipboard.set_text(text);
            }
            Err(_) => log::warn!("clipboard from {peer} is not valid UTF-8"),
        }
    }

    /// forget the state of a disconnected peer
    pub(crate) fn remove_peer(&self, peer: P) {
        self.last_synced.borrow_mut().remove(&peer);
        self.assemblers.borrow_mut().remove(&peer);
    }
}

/// encoded [`ProtoEvent::ClipboardRequest`]
pub(crate) fn request_message() -> Vec<u8> {
    let (buf, len) = ProtoEvent::ClipboardRequest.into();
    buf[..len].to_vec()
}

fn hash(text: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    text.hash(&mut hasher);
    hasher.finish()
}
