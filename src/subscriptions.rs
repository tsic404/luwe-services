//! Subscription fan-out with gap detection and a bounded queue (C-94/C-97).

use std::collections::{BTreeMap, VecDeque};

use crate::model::{delta_map, encoded_len, Cursor, Delta};
use crate::protocol::{resync, ServiceError};

/// C-97: per-subscription delta queue ceiling; the next delta above it resyncs.
pub const DELTA_QUEUE_LIMIT_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct Subscription {
    pub consumer_id: String,
    pub domain: String,
    pub backend_id: String,
    pub login_generation: String,
    pub source_generation: String,
    pub cursor: Cursor,
    pub queue: VecDeque<Delta>,
    pub queued_bytes: usize,
    /// Set when the stream cannot continue: `delta_gap`, `source_changed` or
    /// `delta_buffer_overflow`. Distinguishing them is contractual.
    pub resync_reason: Option<&'static str>,
    pub delivered_revision: u64,
    pub bus_name: String,
}

impl Subscription {
    pub fn new(
        consumer_id: String,
        domain: String,
        backend_id: String,
        login_generation: String,
        source_generation: String,
        cursor: Cursor,
        bus_name: String,
    ) -> Self {
        let delivered_revision = cursor.revision;
        Self {
            consumer_id,
            domain,
            backend_id,
            login_generation,
            source_generation,
            cursor,
            queue: VecDeque::new(),
            queued_bytes: 0,
            resync_reason: None,
            delivered_revision,
            bus_name,
        }
    }

    pub fn matches(&self, delta: &Delta) -> bool {
        delta.domain == self.domain
            && delta.backend_id == self.backend_id
            && delta.login_generation == self.login_generation
            && delta.source_generation == self.source_generation
    }

    pub fn reset(&mut self) {
        self.queue.clear();
        self.queued_bytes = 0;
    }

    /// Queue one delta, enforcing continuity and the size ceiling.
    ///
    /// A gap is not recoverable by buffering: the consumer must re-read, so a
    /// non-consecutive revision clears the queue and marks the reason. Only a
    /// queue that would exceed 1 MiB reports `delta_buffer_overflow`.
    pub fn offer(&mut self, delta: &Delta) {
        if self.resync_reason.is_some() {
            return;
        }
        if !self.matches(delta) {
            self.reset();
            self.resync_reason = Some("source_changed");
            return;
        }
        if delta.revision <= self.delivered_revision {
            return;
        }
        if delta.revision != self.delivered_revision + 1 {
            self.reset();
            self.resync_reason = Some("delta_gap");
            return;
        }
        let size = encoded_len(&delta_map(delta));
        if self.queued_bytes + size > DELTA_QUEUE_LIMIT_BYTES {
            self.reset();
            self.resync_reason = Some("delta_buffer_overflow");
            return;
        }
        self.queue.push_back(delta.clone());
        self.queued_bytes += size;
        self.delivered_revision = delta.revision;
    }

    /// Hand the queued deltas to the consumer and advance its cursor.
    pub fn drain(&mut self) -> Result<Vec<Delta>, ServiceError> {
        if let Some(reason) = self.resync_reason.take() {
            self.reset();
            return Err(resync(reason));
        }
        let pending: Vec<Delta> = self.queue.drain(..).collect();
        self.queued_bytes = 0;
        if let Some(last) = pending.last() {
            self.cursor = Cursor::new(
                self.login_generation.clone(),
                self.backend_id.clone(),
                self.source_generation.clone(),
                last.revision,
            );
        }
        Ok(pending)
    }
}

#[derive(Debug, Default)]
pub struct Fanout {
    pub subscriptions: BTreeMap<u64, Subscription>,
    next_id: u64,
}

impl Fanout {
    pub fn subscribe(&mut self, subscription: Subscription) -> u64 {
        self.next_id += 1;
        let id = self.next_id;
        self.subscriptions.insert(id, subscription);
        id
    }

    pub fn unsubscribe(&mut self, id: u64) {
        self.subscriptions.remove(&id);
    }

    pub fn clear(&mut self) {
        self.subscriptions.clear();
    }

    /// Fan one delta out to matching subscriptions; return the touched ids.
    pub fn publish(&mut self, delta: &Delta) -> Vec<u64> {
        let mut touched = Vec::new();
        for (id, sub) in self.subscriptions.iter_mut() {
            if sub.matches(delta) {
                sub.offer(delta);
                touched.push(*id);
            }
        }
        touched
    }

    pub fn count_for(&self, consumer_id: &str) -> usize {
        self.subscriptions
            .values()
            .filter(|sub| sub.consumer_id == consumer_id)
            .count()
    }

    pub fn ids_for(&self, consumer_id: &str) -> Vec<u64> {
        self.subscriptions
            .iter()
            .filter(|(_, sub)| sub.consumer_id == consumer_id)
            .map(|(id, _)| *id)
            .collect()
    }
}
