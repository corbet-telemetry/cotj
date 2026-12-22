//! The journal writer's intake (cut 2.1): producers send batches of records, the writer appends
//! them to the log and acknowledges each one once the local, unsigned head that covers it is
//! durable.
//!
//! * [`Intake`] is the single writer's state machine. It owns the [`FsLog`](store::FsLog)
//!   and knows, per sequence space (producer, service), which numbers are in the log.
//! * [`server`] puts it behind a local Unix socket speaking one JSON line per request and per
//!   response (`corbet.cot.journal.append/1.0`, see [`wire`]).
//!
//! The rules (cut 2.1, 2.2):
//!
//! * a record with the same (producer, service, sequence) and the SAME canonical bytes as one in
//!   the log is a duplicate: acknowledged with the index it already has, appended nowhere;
//! * with DIFFERENT bytes it is not appended: the writer appends a `conflict` record naming both
//!   hashes, and refuses the arrival. Repeating the same refused bytes does not append another
//!   `conflict`: the answer points at the one already recorded;
//! * a record beyond the next expected number is appended and the missing numbers become a
//!   pending gap with a deadline (the producer's retry window). Arrivals that fill it shrink it;
//!   what is still missing at the deadline is recorded as `evidence_lost` with a `gap`;
//! * nothing is acknowledged before the batch is durable (`FsLog::append` returned).
//!
//! Time is passed in ([`Moment`]), never read here, so the window is testable.

use journal::record::{
    Body, Conflict, EvidenceLost, Gap, Hex32, Ident, JsInt, Nanos, Producer, Record, RecordError,
    Ref, Schema, SeqKey, Text,
};
use journal::{Hash, Stored};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;
use store::{FsLog, StoreError};

pub mod limits;
pub mod peer;
pub mod server;
pub mod wire;

/// A point in time as the intake needs it: a monotonic reading (for the retry window) and the wall
/// clock (for the writer's own records).
#[derive(Clone, Copy, Debug)]
pub struct Moment {
    /// Time since some fixed start of this process; only differences matter.
    pub mono: Duration,
    /// Nanoseconds since the Unix epoch.
    pub wall_ns: u64,
}

/// What the writer is told at start.
#[derive(Clone, Debug)]
pub struct Config {
    /// The sequence space of the writer's own records: `corbet.cot.writer@<environment>`.
    pub writer_service: Ident,
    /// How long a missing number may stay missing before it is recorded as lost. A parameter; the
    /// production value is the producers' retry window and is the owner's to set.
    pub retry_window: Duration,
}

/// What became of one record of a batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Appended at this leaf index.
    Appended {
        /// The leaf index.
        index: u64,
    },
    /// Already in the log with the same bytes, at this leaf index.
    Duplicate {
        /// The leaf index it already has.
        index: u64,
    },
    /// Different bytes for a sequence number already in the log. Not appended; refused as the
    /// original.
    Conflict {
        /// The leaf index of the record in the log.
        original_index: u64,
        /// The leaf index of the `conflict` record that names both.
        conflict_index: u64,
    },
    /// Not a record this writer takes.
    Refused {
        /// A stable word: `E-JOURNAL-SIZE`, `bad_record`, `reserved_producer` or
        /// `unauthorized_producer` (the peer's group is not configured for this
        /// producer; see [`crate::peer::PeerPolicy`]).
        reason: &'static str,
        /// A human-readable detail.
        detail: String,
    },
}

/// The answer to one batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// The local tree size after the batch; every `Appended`, `Duplicate` and `Conflict` is
    /// included in a tree of this size and the head of that size is durable.
    pub tree_size: u64,
    /// One outcome per record, in request order.
    pub outcomes: Vec<Outcome>,
}

/// Why the intake could not do its job.
#[derive(Debug, thiserror::Error)]
pub enum IntakeError {
    /// The log failed.
    #[error("{0}")]
    Store(#[from] StoreError),
    /// An entry of the log is not a journal record, so the log is not one this writer can extend.
    #[error("log entry {index} is not a journal record: {source}")]
    BadEntry {
        /// The leaf index.
        index: u64,
        /// What is wrong with it.
        source: RecordError,
    },
    /// The writer could not build one of its own records.
    #[error("{0}")]
    Own(#[from] RecordError),
}

/// A range of sequence numbers, inclusive.
type Range = (u64, u64);

/// What the writer knows about one sequence space.
#[derive(Default)]
struct Space {
    /// Every number in the log: the leaf index and SHA-256 of the canonical bytes.
    seen: HashMap<u64, (u64, [u8; 32])>,
    /// The highest number seen.
    max: u64,
    /// Missing numbers still inside the retry window: from -> (to, deadline).
    pending: BTreeMap<u64, (u64, Duration)>,
    /// Ranges recorded as lost by an `evidence_lost` record.
    lost: Vec<Range>,
    /// `conflict` records already written: (number, SHA-256 of the refused bytes) -> leaf index.
    conflicts: HashMap<(u64, [u8; 32]), u64>,
}

type SpaceKey = (Producer, String);

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// `range` minus `holes`, as sorted ranges.
fn subtract(range: Range, holes: &[Range]) -> Vec<Range> {
    let mut holes: Vec<Range> = holes.to_vec();
    holes.sort_unstable();
    let mut out = Vec::new();
    let mut at = range.0;
    for (from, to) in holes {
        if to < at || from > range.1 {
            continue;
        }
        if from > at {
            out.push((at, from - 1));
        }
        at = at.max(to.saturating_add(1));
        if at > range.1 {
            return out;
        }
    }
    if at <= range.1 {
        out.push((at, range.1));
    }
    out
}

/// The writer's state machine around one open log.
pub struct Intake {
    log: FsLog,
    cfg: Config,
    spaces: HashMap<SpaceKey, Space>,
    /// The next sequence number of the writer's own records.
    writer_seq: u64,
}

impl Intake {
    /// Take over an open log: read every entry to learn what is in it. Numbers missing in a
    /// space and not covered by a recorded gap become pending gaps whose window starts now (the
    /// writer was down; the producers could not retry).
    pub fn open(log: FsLog, cfg: Config, now: Moment) -> Result<Intake, IntakeError> {
        let mut intake = Intake {
            log,
            cfg,
            spaces: HashMap::new(),
            writer_seq: 1,
        };
        intake.scan(now)?;
        Ok(intake)
    }

    fn scan(&mut self, now: Moment) -> Result<(), IntakeError> {
        let mut spaces: HashMap<SpaceKey, Space> = HashMap::new();
        let mut failure = None;
        self.log.for_each_entry(|index, bytes| {
            if failure.is_some() {
                return;
            }
            let entry = match Stored::parse(bytes) {
                Ok(entry) => entry,
                Err(source) => {
                    failure = Some(IntakeError::BadEntry { index, source });
                    return;
                }
            };
            // an entry of an unknown kind holds its number like any other
            let (producer, service, seq) = entry.number();
            let space = spaces.entry((producer, service.to_string())).or_default();
            space.seen.insert(seq, (index, sha256(bytes)));
            space.max = space.max.max(seq);
            let Stored::Record(record) = entry else {
                return;
            };
            match record.body {
                Body::EvidenceLost(EvidenceLost { gap: Some(g), .. }) => {
                    spaces
                        .entry((g.producer, g.service.as_str().to_string()))
                        .or_default()
                        .lost
                        .push((g.from_seq.get(), g.to_seq.get()));
                }
                Body::Conflict(c) => {
                    spaces
                        .entry((c.subject.producer, c.subject.service.as_str().to_string()))
                        .or_default()
                        .conflicts
                        .insert(
                            (c.subject.producer_seq.get(), c.conflicting_hash.0.0),
                            index,
                        );
                }
                _ => {}
            }
        })?;
        if let Some(e) = failure {
            return Err(e);
        }
        for space in spaces.values_mut() {
            let mut keys: Vec<u64> = space.seen.keys().copied().collect();
            keys.sort_unstable();
            let mut prev = 0;
            for k in keys {
                if k > prev + 1 {
                    for (from, to) in subtract((prev + 1, k - 1), &space.lost) {
                        space
                            .pending
                            .insert(from, (to, now.mono + self.cfg.retry_window));
                    }
                }
                prev = k;
            }
        }
        self.writer_seq = spaces
            .get(&(
                Producer::Writer,
                self.cfg.writer_service.as_str().to_string(),
            ))
            .map_or(1, |s| s.max + 1);
        self.spaces = spaces;
        Ok(())
    }

    /// The log, for signing (`FsLog::sign_head`) and proofs.
    pub fn log(&self) -> &FsLog {
        &self.log
    }

    /// Arm a fault in the log's next write (a test seam for the crash tests, see
    /// [`store::Fault`]).
    pub fn inject_fault(&self, fault: store::Fault) {
        self.log.inject_fault(fault);
    }

    /// Missing numbers still inside their window: (producer, service, from, to), sorted.
    pub fn pending_gaps(&self) -> Vec<(Producer, String, u64, u64)> {
        let mut out: Vec<_> = self
            .spaces
            .iter()
            .flat_map(|((p, s), space)| {
                space
                    .pending
                    .iter()
                    .map(move |(from, (to, _))| (*p, s.clone(), *from, *to))
            })
            .collect();
        out.sort();
        out
    }

    /// Append one batch. Each element is one record's canonical bytes, exactly as the producer
    /// sent them. Returns only after the batch is durable (or an error: then nothing was
    /// acknowledged, and the producers keep their records and retry).
    pub fn append(&mut self, records: &[&[u8]], now: Moment) -> Result<Answer, IntakeError> {
        self.append_batch_for(records, None, now)
    }

    /// Append one batch on behalf of a peer allowed to send only as `allowed`'s
    /// producers (`None` in [`Intake::append`] means any producer but `writer`, as
    /// before). A record whose producer is not in the set is refused with
    /// `unauthorized_producer` and stages nothing: sequence state is untouched, so
    /// the producer's real owner can still send that number. The `writer` check
    /// stays first, so a `writer` record is `reserved_producer` whoever sends it.
    pub fn append_batch_for(
        &mut self,
        records: &[&[u8]],
        allowed: Option<&BTreeSet<Producer>>,
        now: Moment,
    ) -> Result<Answer, IntakeError> {
        self.guarded(now, |me| me.append_batch(records, allowed, now))
    }

    /// Run `f`; if it fails, whatever it changed in memory but did not make durable is forgotten
    /// by rebuilding the state from the log.
    fn guarded<T>(
        &mut self,
        now: Moment,
        f: impl FnOnce(&mut Self) -> Result<T, IntakeError>,
    ) -> Result<T, IntakeError> {
        match f(self) {
            Ok(v) => Ok(v),
            Err(e) => {
                self.scan(now)?;
                Err(e)
            }
        }
    }

    fn append_batch(
        &mut self,
        records: &[&[u8]],
        allowed: Option<&BTreeSet<Producer>>,
        now: Moment,
    ) -> Result<Answer, IntakeError> {
        let mut staged: Vec<Vec<u8>> = Vec::new();
        let base = self.log.tree().size();
        let mut outcomes = Vec::with_capacity(records.len());
        for bytes in records {
            let outcome = self.admit(bytes, allowed, base, &mut staged, now)?;
            outcomes.push(outcome);
        }
        self.commit(staged)?;
        Ok(Answer {
            tree_size: self.log.tree().size(),
            outcomes,
        })
    }

    /// Record a signing outage as one writer-owned `evidence_lost` record and return its leaf
    /// index.
    ///
    /// The record's `lost` reference names store `checkpoint_signing`, the wall-clock span
    /// [`from_ns`, `now.wall_ns`] during which newly appended records stayed unsigned, and the
    /// unsigned head's root as its hash. `from_ns` beyond `now.wall_ns` (a backwards wall-clock
    /// adjustment) is clamped to `now.wall_ns`, so the reference never violates the
    /// `from_ns <= to_ns` rule. `gap` is `None`: this is a signing-availability gap, not a
    /// producer sequence gap, so no producer sequence is silenced by it.
    ///
    /// The record is staged and appended with the same rollback discipline as
    /// [`Intake::tick`] and [`Intake::append_batch`]: a failed write rebuilds the state from
    /// the log, so `writer_seq` never advances past what is durable.
    pub fn record_signing_gap(
        &mut self,
        from_ns: u64,
        head_root: Hash,
        why: &str,
        now: Moment,
    ) -> Result<u64, IntakeError> {
        self.guarded(now, |me| {
            me.record_signing_gap_inner(from_ns, head_root, why, now)
        })
    }

    fn record_signing_gap_inner(
        &mut self,
        from_ns: u64,
        head_root: Hash,
        why: &str,
        now: Moment,
    ) -> Result<u64, IntakeError> {
        let base = self.log.tree().size();
        let mut staged = Vec::new();
        let index = self.stage_own(
            Body::EvidenceLost(EvidenceLost {
                lost: Ref {
                    store: Ident::new("checkpoint_signing")?,
                    from_ns: Some(Nanos(from_ns.min(now.wall_ns))),
                    to_ns: Some(Nanos(now.wall_ns)),
                    hash: Hex32(head_root),
                },
                gap: None,
                why: Text::new(why)?,
                found_at_ns: Nanos(now.wall_ns),
            }),
            now,
            base,
            &mut staged,
        )?;
        self.commit(staged)?;
        Ok(index)
    }

    /// Record every pending gap whose window has ended as `evidence_lost`. Returns how many gaps
    /// were recorded.
    pub fn tick(&mut self, now: Moment) -> Result<usize, IntakeError> {
        self.guarded(now, |me| me.tick_gaps(now))
    }

    fn tick_gaps(&mut self, now: Moment) -> Result<usize, IntakeError> {
        let mut due: Vec<(Producer, String, u64, u64)> = Vec::new();
        for ((producer, service), space) in &self.spaces {
            for (from, (to, deadline)) in &space.pending {
                if *deadline <= now.mono {
                    due.push((*producer, service.clone(), *from, *to));
                }
            }
        }
        due.sort();
        let mut staged = Vec::new();
        let base = self.log.tree().size();
        for (producer, service, from, to) in &due {
            let gap = Gap {
                producer: *producer,
                service: Ident::new(service.as_str())?,
                from_seq: JsInt::new(*from)?,
                to_seq: JsInt::new(*to)?,
            };
            self.stage_own(
                Body::EvidenceLost(EvidenceLost {
                    lost: gap_ref(&gap)?,
                    gap: Some(gap),
                    why: Text::new(
                        "producer sequence numbers never arrived within the retry window",
                    )?,
                    found_at_ns: Nanos(now.wall_ns),
                }),
                now,
                base,
                &mut staged,
            )?;
            if let Some(space) = self.spaces.get_mut(&(*producer, service.clone())) {
                space.pending.remove(from);
                space.lost.push((*from, *to));
            }
        }
        self.commit(staged)?;
        Ok(due.len())
    }

    /// Make the staged entries durable (the log rolls its own tree back if it cannot).
    fn commit(&mut self, staged: Vec<Vec<u8>>) -> Result<(), IntakeError> {
        if !staged.is_empty() {
            self.log.append(&staged)?;
        }
        Ok(())
    }

    /// Decide what one arrival is, update the state as if it were durable, and stage what must be
    /// appended.
    fn admit(
        &mut self,
        bytes: &[u8],
        allowed: Option<&BTreeSet<Producer>>,
        base: u64,
        staged: &mut Vec<Vec<u8>>,
        now: Moment,
    ) -> Result<Outcome, IntakeError> {
        let record = match Record::parse(bytes) {
            Ok(r) => r,
            Err(e) => {
                let reason = if matches!(e, RecordError::Size { .. }) {
                    "E-JOURNAL-SIZE"
                } else {
                    "bad_record"
                };
                return Ok(Outcome::Refused {
                    reason,
                    detail: e.to_string(),
                });
            }
        };
        if record.producer == Producer::Writer {
            return Ok(Outcome::Refused {
                reason: "reserved_producer",
                detail: "records of the writer are made by the writer".into(),
            });
        }
        if let Some(allowed) = allowed
            && !allowed.contains(&record.producer)
        {
            return Ok(Outcome::Refused {
                reason: "unauthorized_producer",
                detail: format!(
                    "peer is not authorized to send as producer {:?}",
                    record.producer
                ),
            });
        }
        let key = (record.producer, record.service.as_str().to_string());
        let seq = record.producer_seq.get();
        let hash = sha256(bytes);
        let window = self.cfg.retry_window;
        let space = self.spaces.entry(key.clone()).or_default();

        if let Some(&(index, existing)) = space.seen.get(&seq) {
            if existing == hash {
                return Ok(Outcome::Duplicate { index });
            }
            if let Some(&conflict_index) = space.conflicts.get(&(seq, hash)) {
                return Ok(Outcome::Conflict {
                    original_index: index,
                    conflict_index,
                });
            }
            let conflict = Conflict {
                subject: SeqKey {
                    producer: record.producer,
                    service: record.service.clone(),
                    producer_seq: record.producer_seq,
                },
                original_hash: Hex32(Hash(existing)),
                conflicting_hash: Hex32(Hash(hash)),
            };
            let conflict_index = self.stage_own(Body::Conflict(conflict), now, base, staged)?;
            if let Some(space) = self.spaces.get_mut(&key) {
                space.conflicts.insert((seq, hash), conflict_index);
            }
            return Ok(Outcome::Conflict {
                original_index: index,
                conflict_index,
            });
        }

        let index = base + staged.len() as u64;
        staged.push(bytes.to_vec());
        space.seen.insert(seq, (index, hash));
        if seq > space.max {
            if seq > space.max + 1 {
                space
                    .pending
                    .insert(space.max + 1, (seq - 1, now.mono + window));
            }
            space.max = seq;
        } else if let Some((&from, &(to, deadline))) = space.pending.range(..=seq).next_back()
            && seq <= to
        {
            // The number was missing and has arrived: the range splits around it.
            space.pending.remove(&from);
            if from < seq {
                space.pending.insert(from, (seq - 1, deadline));
            }
            if seq < to {
                space.pending.insert(seq + 1, (to, deadline));
            }
        }
        Ok(Outcome::Appended { index })
    }

    /// Build one of the writer's own records, stage it and enter it in the writer's own space.
    fn stage_own(
        &mut self,
        body: Body,
        now: Moment,
        base: u64,
        staged: &mut Vec<Vec<u8>>,
    ) -> Result<u64, IntakeError> {
        let seq = self.writer_seq;
        let record = Record {
            schema: Schema,
            producer: Producer::Writer,
            producer_seq: JsInt::new(seq)?,
            service: self.cfg.writer_service.clone(),
            at_ns: Nanos(now.wall_ns),
            recorded_at_ns: Nanos(now.wall_ns),
            refs: vec![],
            body,
        };
        let bytes = record.canonical_bytes()?;
        let index = base + staged.len() as u64;
        let space = self
            .spaces
            .entry((
                Producer::Writer,
                self.cfg.writer_service.as_str().to_string(),
            ))
            .or_default();
        space.seen.insert(seq, (index, sha256(&bytes)));
        space.max = seq;
        self.writer_seq += 1;
        staged.push(bytes);
        Ok(index)
    }
}

/// The reference an `evidence_lost` record carries for a sequence gap: there is no stored
/// evidence, so the store is `producer_sequence` and the hash is SHA-256 of the gap's canonical
/// (RFC 8785) JSON.
fn gap_ref(gap: &Gap) -> Result<Ref, IntakeError> {
    let bytes = serde_json_canonicalizer::to_vec(gap).map_err(RecordError::from)?;
    Ok(Ref {
        store: Ident::new("producer_sequence")?,
        from_ns: None,
        to_ns: None,
        hash: Hex32(Hash(sha256(&bytes))),
    })
}
