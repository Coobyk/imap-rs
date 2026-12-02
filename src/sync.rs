//! Caller-owned CONDSTORE/QRESYNC cache reconciliation primitives.
//!
//! The types in this module deliberately do **not** maintain a hidden cache or
//! infer mailbox state. They implement only transformations that are determined
//! by IMAP wire events and explicit caller input:
//!
//! - [`UidMap`] maintains the one-based message-sequence-to-UID mapping. Newly
//!   arrived messages are unknown slots until FETCH evidence supplies their
//!   UIDs. EXPUNGE applies immediate sequence renumbering, live VANISHED
//!   removes visible UIDs, and VANISHED (EARLIER) removes only explicitly known
//!   cached UIDs.
//! - [`HighestModSeqTracker`] applies the RFC 7162 tagged-command-boundary
//!   algorithm for HIGHESTMODSEQ. In particular, per-message MODSEQ values are
//!   considered only after a complete command batch, and an explicit
//!   HIGHESTMODSEQ response code wins even when it is lower because a VANISHED
//!   report with a lower mod-sequence may have been delayed.
//!
//! The caller remains responsible for cache ownership and epoch validation:
//! when UIDVALIDITY changes, discard the UID map and cached HIGHESTMODSEQ;
//! when NOMODSEQ is reported, discard cached mod-sequence state and do not use
//! CHANGEDSINCE/UNCHANGEDSINCE for that mailbox. Events must be applied in
//! wire order. QRESYNC opening data is the one deliberate exception:
//! VANISHED (EARLIER) describes pre-SELECT history and must transform the
//! stale snapshot before the initial current EXISTS count is used, which is
//! why [`UidMap::rebase_after_qresync`] is provided. If an event cannot be
//! reconciled, discard or fully resynchronize the mapping rather than trying
//! to repair it by guessing.
//!
//! QRESYNC sequence-match data can reduce the size of VANISHED responses, but
//! sparse samples necessarily trade bandwidth for the amount of positional
//! evidence available to the client. Applications that require exact positional
//! reconstruction should either avoid sparse match data or validate the result
//! with explicit UID FETCH data. This module exposes construction helpers but
//! does not pretend that sparse sequence-match evidence identifies expunged
//! messages that the server omitted.

use crate::client::CommandResult;
use crate::error::{Error, Result};
use crate::response::UntaggedResponse;
use crate::types::{
    FetchItem, FetchResponse, QResyncSelection, ResponseCode, SequenceSet, Vanished,
};
use std::collections::{BTreeMap, BTreeSet};

fn invalid_input(message: impl Into<String>) -> Error {
    Error::InvalidInput(message.into())
}

fn protocol(message: impl Into<String>) -> Error {
    Error::Protocol(message.into())
}

fn sequence_index(sequence_number: u32, len: usize, context: &str) -> Result<usize> {
    if sequence_number == 0 {
        return Err(invalid_input(format!(
            "{context} sequence numbers must be non-zero"
        )));
    }
    let index = usize::try_from(sequence_number - 1)
        .map_err(|_| invalid_input(format!("{context} sequence number is out of range")))?;
    if index >= len {
        return Err(protocol(format!(
            "{context} sequence number {sequence_number} is outside the cached mailbox length {len}"
        )));
    }
    Ok(index)
}

fn sequence_number_from_index(index: usize) -> u32 {
    u32::try_from(index + 1).expect("UID map positions are bounded by the IMAP u32 sequence space")
}

fn compact_sequence_set(numbers: &[u32]) -> Option<SequenceSet> {
    let (&first, rest) = numbers.split_first()?;
    let mut encoded = String::new();
    let mut start = first;
    let mut end = first;

    fn flush(encoded: &mut String, start: u32, end: u32) {
        if !encoded.is_empty() {
            encoded.push(',');
        }
        if start == end {
            encoded.push_str(&start.to_string());
        } else {
            encoded.push_str(&start.to_string());
            encoded.push(':');
            encoded.push_str(&end.to_string());
        }
    }

    for &number in rest {
        if Some(number) == end.checked_add(1) {
            end = number;
        } else {
            flush(&mut encoded, start, end);
            start = number;
            end = number;
        }
    }
    flush(&mut encoded, start, end);
    Some(SequenceSet::from_validated(encoded))
}

/// How a FETCH UID item affected one UID-map slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchUidObservation {
    /// The FETCH response did not contain a UID item, so it provides no
    /// positional evidence.
    Missing,
    /// The slot already associated the same sequence number and UID.
    Confirmed { sequence_number: u32, uid: u32 },
    /// The slot was previously unknown and the UID association was recorded.
    Recorded { sequence_number: u32, uid: u32 },
}

/// One removal caused by a VANISHED response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VanishedRemoval {
    /// A previously known UID was removed from an exact pre-removal sequence
    /// position.
    Known { uid: u32, sequence_number: u32 },
    /// A live VANISHED response necessarily removed one previously unknown
    /// slot in the UID-ordered interval implied by the UID. When several
    /// unknown slots occupy that interval, the exact position cannot be
    /// distinguished without additional FETCH evidence, so no sequence number
    /// is exposed.
    UnknownPosition { uid: u32 },
}

/// Result of applying one VANISHED response to a UID map.
///
/// Removals are reported in ascending UID order, which is the canonical order
/// used internally for positional consistency. For live VANISHED,
/// `unmatched_uids` is empty because an unplaceable UID is an error. For
/// VANISHED (EARLIER), unmatched UIDs are normal: they may have been expunged
/// before the cached snapshot, may never have been cached, or may correspond to
/// unknown slots that cannot be identified safely.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VanishedOutcome {
    pub removals: Vec<VanishedRemoval>,
    pub unmatched_uids: Vec<u32>,
}

/// Result of rebasing a complete stale cache after SELECT/EXAMINE (QRESYNC).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QresyncRebaseOutcome {
    /// Number of unknown tail slots appended to represent messages that arrived
    /// after the cached snapshot. Their UIDs must be discovered with FETCH/UID
    /// FETCH evidence; they are never inferred.
    pub added_unknown: usize,
    /// Outcomes of the VANISHED (EARLIER) responses in ascending input order.
    pub vanished: Vec<VanishedOutcome>,
}

/// A typed mailbox-size/sequence-mapping event extracted from wire data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UidMapEvent {
    /// An absolute mailbox message count. Increases append unknown slots;
    /// decreases are not reconcilable because only EXPUNGE/VANISHED identify
    /// the removed positions.
    Exists(u32),
    /// A live EXPUNGE response. The value is a message sequence number after
    /// all prior EXPUNGE renumbering in the same wire-order event stream.
    Expunge(u32),
    /// A typed VANISHED response. The `earlier` bit selects historical-cache
    /// or live-removal semantics.
    Vanished(Vanished),
    /// A sequence/UID association supplied by a FETCH response.
    FetchUid { sequence_number: u32, uid: u32 },
}

impl UidMapEvent {
    /// Extract the positional synchronization event represented by one
    /// untagged response.
    ///
    /// Responses that do not carry sequence/UID mapping information return
    /// `None`. A FETCH response without a UID item also returns `None`; it
    /// cannot update or validate the mapping by itself.
    pub fn from_untagged(response: &UntaggedResponse) -> Result<Option<Self>> {
        match response {
            UntaggedResponse::Exists(count) => Ok(Some(Self::Exists(*count))),
            UntaggedResponse::Expunge(sequence_number) => Ok(Some(Self::Expunge(*sequence_number))),
            UntaggedResponse::Vanished(vanished) => Ok(Some(Self::Vanished(vanished.clone()))),
            UntaggedResponse::Fetch(fetch) => {
                Ok(extract_fetch_uid(fetch)?.map(|uid| Self::FetchUid {
                    sequence_number: fetch.sequence_number,
                    uid,
                }))
            }
            _ => Ok(None),
        }
    }

    /// Extract every positional UID-map event from an untagged response batch,
    /// preserving wire order.
    ///
    /// Non-positional responses and FETCH responses without UID items are
    /// skipped. The caller remains responsible for ensuring that the batch
    /// belongs to the mailbox/cache epoch being reconciled; notably, data
    /// before a QRESYNC CLOSED response code belongs to the previously selected
    /// mailbox and must not be fed into the newly selected mailbox's map.
    /// A SELECT/EXAMINE (QRESYNC) or UID FETCH (VANISHED) batch must not be
    /// applied unchanged: separate its VANISHED (EARLIER) data and use the
    /// caller's explicit historical resynchronization procedure (for QRESYNC
    /// selection, [`UidMap::rebase_after_qresync`]) before applying later live
    /// events and current-position FETCH evidence in wire order.
    pub fn from_untagged_batch(responses: &[UntaggedResponse]) -> Result<Vec<Self>> {
        let mut events = Vec::new();
        for response in responses {
            if let Some(event) = Self::from_untagged(response)? {
                events.push(event);
            }
        }
        Ok(events)
    }
}

/// The result of applying one typed UID-map event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UidMapEventOutcome {
    Exists { added: usize },
    Expunge { uid: Option<u32> },
    Vanished(VanishedOutcome),
    FetchUid(FetchUidObservation),
}

/// A caller-owned one-based sequence-to-UID mapping.
///
/// Every slot is either a known UID or an unknown placeholder. Unknown slots
/// are created only for positions whose existence is known (normally from
/// SELECT/EXAMINE or an EXISTS increase) but whose UID has not yet been
/// observed. UIDs are unique and strictly increasing in sequence order; the
/// map enforces that invariant whenever evidence is inserted.
///
/// `max_entries` is an explicit memory bound. Because `EXISTS` is server
/// controlled, callers should choose a bound appropriate to their application
/// rather than copying an unbounded server count into memory.
///
/// The mapping is intentionally not a complete message cache. It reconciles
/// positions and identities only. Applications can use known UIDs as keys into
/// their own metadata/body stores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UidMap {
    slots: Vec<Option<u32>>,
    max_entries: usize,
}

impl UidMap {
    /// Create an empty mapping with an explicit maximum number of positions.
    pub fn new(max_entries: usize) -> Self {
        Self {
            slots: Vec::new(),
            max_entries,
        }
    }

    /// Create a mapping containing `exists` unknown positions.
    pub fn with_unknown_count(exists: u32, max_entries: usize) -> Result<Self> {
        let mut map = Self::new(max_entries);
        map.apply_exists(exists)?;
        Ok(map)
    }

    /// Create a complete mapping from the caller's authoritative UID ordering.
    ///
    /// The input is the complete sequence order, not merely a set: the first
    /// UID is sequence number 1, the second is sequence number 2, and so on.
    /// UIDs must be non-zero and strictly ascending.
    pub fn from_uids(uids: impl IntoIterator<Item = u32>, max_entries: usize) -> Result<Self> {
        let mut slots = Vec::new();
        let mut previous = None;
        for uid in uids {
            if uid == 0 {
                return Err(invalid_input("UIDs must be non-zero"));
            }
            if previous.is_some_and(|previous| uid <= previous) {
                return Err(invalid_input(
                    "UID map input must be strictly ascending in sequence order",
                ));
            }
            if slots.len() == max_entries {
                return Err(invalid_input(
                    "UID map input exceeds the caller-provided entry limit",
                ));
            }
            if slots.len() == usize::try_from(u32::MAX).unwrap_or(usize::MAX) {
                return Err(invalid_input(
                    "UID maps cannot exceed the IMAP u32 sequence-number space",
                ));
            }
            slots.push(Some(uid));
            previous = Some(uid);
        }
        Ok(Self { slots, max_entries })
    }

    /// Number of currently represented message positions.
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Return the slot at a one-based sequence number.
    ///
    /// The outer `Option` indicates whether the sequence number exists. The
    /// inner value is the known UID, or `None` for an unknown slot.
    pub fn slot(&self, sequence_number: u32) -> Option<Option<u32>> {
        if sequence_number == 0 {
            return None;
        }
        self.slots
            .get(usize::try_from(sequence_number - 1).ok()?)
            .copied()
    }

    /// Iterate over slots in sequence order. Each item is `Some(uid)` for a
    /// known association or `None` for an unknown position.
    pub fn slots(&self) -> impl ExactSizeIterator<Item = Option<u32>> + '_ {
        self.slots.iter().copied()
    }

    pub fn unknown_count(&self) -> usize {
        self.slots.iter().filter(|slot| slot.is_none()).count()
    }

    /// Whether every position has a known UID.
    pub fn is_complete(&self) -> bool {
        self.slots.iter().all(Option::is_some)
    }

    /// One-based sequence number of a known UID.
    pub fn sequence_of_uid(&self, uid: u32) -> Option<u32> {
        self.slots
            .iter()
            .position(|slot| *slot == Some(uid))
            .map(sequence_number_from_index)
    }

    /// Known UIDs in ascending sequence order. Because the map enforces the
    /// IMAP UID ordering invariant, this is also ascending UID order.
    pub fn known_uids(&self) -> Vec<u32> {
        self.slots.iter().flatten().copied().collect()
    }

    /// Compactly encode all known UIDs for use as QRESYNC `known-uids`.
    ///
    /// `None` means there are no known UIDs; an empty sequence-set is not
    /// valid IMAP syntax. Unknown positions cannot be represented and are not
    /// guessed. Consequently, including this set in QRESYNC makes the
    /// synchronization explicitly partial when the map is incomplete.
    pub fn known_uid_set(&self) -> Option<SequenceSet> {
        compact_sequence_set(&self.known_uids())
    }

    /// Construct QRESYNC sequence-match data for caller-selected positions.
    ///
    /// `sequence_numbers` must be strictly ascending, in range, and refer only
    /// to known-UID slots. The returned sequence and UID sets are compact and
    /// correspond element-by-element in ascending order as required by RFC
    /// 7162. `None` is returned for an empty input because both sequence-sets
    /// would otherwise be invalid empty protocol elements.
    ///
    /// This helper performs no sampling policy. Sparse samples reduce wire
    /// size but provide less positional evidence; choose them as an explicit
    /// application trade-off.
    pub fn sequence_match_data(
        &self,
        sequence_numbers: &[u32],
    ) -> Result<Option<(SequenceSet, SequenceSet)>> {
        if sequence_numbers.is_empty() {
            return Ok(None);
        }

        let mut previous_sequence = 0;
        let mut uids = Vec::with_capacity(sequence_numbers.len());
        for &sequence_number in sequence_numbers {
            if sequence_number <= previous_sequence {
                return Err(invalid_input(
                    "QRESYNC sequence-match positions must be strictly ascending",
                ));
            }
            let index = sequence_index(
                sequence_number,
                self.len(),
                "QRESYNC sequence-match positions",
            )?;
            let Some(uid) = self.slots[index] else {
                return Err(invalid_input(
                    "QRESYNC sequence-match positions must refer to known UIDs",
                ));
            };
            uids.push(uid);
            previous_sequence = sequence_number;
        }

        let sequence_set = compact_sequence_set(sequence_numbers)
            .expect("non-empty validated sequence-match positions compact to a set");
        let uid_set = compact_sequence_set(&uids)
            .expect("non-empty validated sequence-match UIDs compact to a set");
        Ok(Some((sequence_set, uid_set)))
    }

    /// Construct sequence-match data for every known position.
    ///
    /// This maximizes positional evidence but may produce long command lines.
    /// RFC 7162 recommends approximately 8192 octets for generated command
    /// lines, so callers should measure their actual compact sets and choose
    /// an application-specific sampling/partial-sync policy when necessary.
    pub fn complete_sequence_match_data(&self) -> Result<Option<(SequenceSet, SequenceSet)>> {
        let positions = self
            .slots
            .iter()
            .enumerate()
            .filter_map(|(index, slot)| slot.map(|_| sequence_number_from_index(index)))
            .collect::<Vec<_>>();
        self.sequence_match_data(&positions)
    }

    /// Construct QRESYNC selection parameters from explicit epoch values and
    /// the currently known UID mapping.
    ///
    /// The UIDVALIDITY and HIGHESTMODSEQ arguments must come from the caller's
    /// validated cache epoch; this method does not infer either value. Known
    /// UIDs are included in compact form when present. Sequence-match data is
    /// included only when `sequence_match_positions` is `Some`; an empty slice
    /// is treated the same as no match data.
    pub fn qresync_selection(
        &self,
        uid_validity: u32,
        highest_modseq: u64,
        sequence_match_positions: Option<&[u32]>,
    ) -> Result<QResyncSelection> {
        if uid_validity == 0 {
            return Err(invalid_input("QRESYNC uid validity must be non-zero"));
        }
        if highest_modseq == 0 || highest_modseq > 9_223_372_036_854_775_807 {
            return Err(invalid_input(
                "QRESYNC mod-sequence must be non-zero and fit in an unsigned 63-bit integer",
            ));
        }
        let sequence_match_data = match sequence_match_positions {
            Some(positions) => self.sequence_match_data(positions)?,
            None => None,
        };
        Ok(QResyncSelection {
            uid_validity,
            highest_modseq,
            known_uids: self.known_uid_set(),
            sequence_match_data,
        })
    }

    /// Record or confirm an authoritative sequence/UID association.
    ///
    /// A conflicting known association, duplicate UID, or ordering violation is
    /// rejected rather than overwritten. Such a conflict means that the local
    /// mapping and the evidence cannot describe the same mailbox epoch; the
    /// caller should discard or fully resynchronize the mapping.
    pub fn insert_uid(&mut self, sequence_number: u32, uid: u32) -> Result<FetchUidObservation> {
        if uid == 0 {
            return Err(invalid_input("UIDs must be non-zero"));
        }
        let index = sequence_index(sequence_number, self.len(), "FETCH UID evidence")?;
        match self.slots[index] {
            Some(existing) if existing == uid => {
                return Ok(FetchUidObservation::Confirmed {
                    sequence_number,
                    uid,
                });
            }
            Some(existing) => {
                return Err(protocol(format!(
                    "FETCH UID evidence conflicts with the cached mapping at sequence {sequence_number}: cached UID {existing}, reported UID {uid}"
                )));
            }
            None => {}
        }

        if self
            .slots
            .iter()
            .enumerate()
            .any(|(other_index, slot)| other_index != index && *slot == Some(uid))
        {
            return Err(protocol(format!(
                "FETCH UID evidence duplicates UID {uid} at multiple sequence positions"
            )));
        }

        let previous_uid = self.slots[..index].iter().rev().copied().flatten().next();
        let next_uid = self.slots[index + 1..].iter().copied().flatten().next();
        if previous_uid.is_some_and(|previous| previous >= uid)
            || next_uid.is_some_and(|next| next <= uid)
        {
            return Err(protocol(format!(
                "FETCH UID evidence violates strict sequence/UID ordering at sequence {sequence_number}"
            )));
        }

        self.slots[index] = Some(uid);
        Ok(FetchUidObservation::Recorded {
            sequence_number,
            uid,
        })
    }

    /// Apply UID evidence from a typed FETCH response.
    pub fn observe_fetch(&mut self, fetch: &FetchResponse) -> Result<FetchUidObservation> {
        let Some(uid) = extract_fetch_uid(fetch)? else {
            return Ok(FetchUidObservation::Missing);
        };
        self.insert_uid(fetch.sequence_number, uid)
    }

    /// Apply an absolute EXISTS count.
    ///
    /// Increases append unknown positions at the end. IMAP mailboxes are
    /// append-only for new messages, so this is the only positional inference
    /// that EXISTS supports. A decrease is rejected: removal events must be
    /// reconciled through EXPUNGE or VANISHED, which identify the removed
    /// positions. Applying a decreased count by truncating the tail would be
    /// unsafe guessing.
    pub fn apply_exists(&mut self, exists: u32) -> Result<usize> {
        let exists = usize::try_from(exists)
            .map_err(|_| invalid_input("EXISTS count is out of range for this platform"))?;
        if exists < self.len() {
            return Err(protocol(format!(
                "EXISTS decreased from cached length {} to {exists} without positional removal evidence",
                self.len()
            )));
        }
        let added = exists - self.len();
        if added == 0 {
            return Ok(0);
        }
        if exists > self.max_entries {
            return Err(invalid_input(format!(
                "EXISTS count {exists} exceeds the caller-provided UID-map entry limit {}",
                self.max_entries
            )));
        }
        self.slots.try_reserve(added).map_err(|_| {
            invalid_input("unable to allocate additional UID-map positions for EXISTS")
        })?;
        self.slots.resize(exists, None);
        Ok(added)
    }

    /// Apply one live EXPUNGE response and return the UID previously associated
    /// with its sequence number, if known.
    ///
    /// The input must already reflect the immediate renumbering caused by all
    /// prior EXPUNGE responses in wire order, as required by RFC 9051. Removing
    /// the indexed slot performs the corresponding local renumbering.
    pub fn apply_expunge(&mut self, sequence_number: u32) -> Result<Option<u32>> {
        let index = sequence_index(sequence_number, self.len(), "EXPUNGE")?;
        Ok(self.slots.remove(index))
    }

    /// Apply a typed VANISHED response.
    ///
    /// VANISHED (EARLIER) is meaningful only as a transformation of the stale
    /// cache snapshot whose UIDs were supplied to QRESYNC or UID FETCH
    /// (VANISHED). It is not a live mailbox-count decrement and must not be
    /// applied to a map that has already been rebound to the newly selected
    /// EXISTS state. Live VANISHED (without EARLIER) does decrement the current
    /// mailbox count and is reconciled against visible slots.
    ///
    /// `expansion_limit` explicitly bounds the memory used to materialize the
    /// compact UID set. Expansion is completed and validated before any slot is
    /// removed, so exceeding the limit leaves the map unchanged.
    pub fn apply_vanished(
        &mut self,
        vanished: &Vanished,
        expansion_limit: usize,
    ) -> Result<VanishedOutcome> {
        let mut uids = vanished.uids.expand_bounded(expansion_limit)?;
        uids.sort_unstable();
        if vanished.earlier {
            self.apply_vanished_earlier_sorted(uids)
        } else {
            self.apply_live_vanished_sorted(uids)
        }
    }

    /// Rebase a complete stale full-mailbox mapping after a successful
    /// SELECT/EXAMINE (QRESYNC), then append unknown tail slots up to the
    /// server-supplied current EXISTS count.
    ///
    /// This helper encodes the only safe ordering for the opening
    /// resynchronization data: VANISHED (EARLIER) transforms the stale cached
    /// snapshot first because those removals predate the SELECT baseline; the
    /// initial EXISTS count is already expressed after those removals and is
    /// therefore applied only afterward. After validating UIDVALIDITY, collect
    /// the opening VANISHED (EARLIER) responses, call this method once with
    /// the initial EXISTS count, and then apply the remaining live events and
    /// resynchronization FETCH evidence in wire order. Do not feed either the
    /// consumed initial EXISTS or the historical VANISHED responses to
    /// [`UidMap::apply_batch`] a second time.
    ///
    /// The operation is atomic and intentionally conservative. The input map
    /// must be complete: unknown slots mean the caller lacked UID knowledge
    /// before reconnecting, so exact positional reconstruction cannot be
    /// guaranteed. Every supplied response must have the EARLIER tag. The
    /// caller must also have established that UIDVALIDITY is unchanged and
    /// that the server response is complete for the cached UIDs. In
    /// particular, sparse sequence-match data may deliberately suppress exact
    /// expunge identity information; use dense match data or explicit UID
    /// validation when exact reconstruction is required.
    pub fn rebase_after_qresync(
        &mut self,
        exists: u32,
        vanished_earlier: &[Vanished],
        expansion_limit: usize,
    ) -> Result<QresyncRebaseOutcome> {
        if !self.is_complete() {
            return Err(invalid_input(
                "QRESYNC cache rebasing requires a complete UID map without unknown slots",
            ));
        }
        if vanished_earlier.iter().any(|vanished| !vanished.earlier) {
            return Err(invalid_input(
                "QRESYNC cache rebasing accepts only VANISHED (EARLIER) responses",
            ));
        }

        let mut working = self.clone();
        let mut outcomes = Vec::with_capacity(vanished_earlier.len());
        for vanished in vanished_earlier {
            outcomes.push(working.apply_vanished(vanished, expansion_limit)?);
        }
        let added_unknown = working.apply_exists(exists)?;
        *self = working;
        Ok(QresyncRebaseOutcome {
            added_unknown,
            vanished: outcomes,
        })
    }

    fn apply_vanished_earlier_sorted(&mut self, mut uids: Vec<u32>) -> Result<VanishedOutcome> {
        uids.dedup();
        let known_positions = self.known_positions();
        let mut removal_plans = Vec::new();
        let mut unmatched_uids = Vec::new();

        for uid in uids {
            if let Some(&index) = known_positions.get(&uid) {
                removal_plans.push((uid, index));
            } else {
                unmatched_uids.push(uid);
            }
        }

        let removals = removal_plans
            .iter()
            .map(|&(uid, index)| VanishedRemoval::Known {
                uid,
                sequence_number: sequence_number_from_index(index),
            })
            .collect();
        removal_plans.sort_unstable_by_key(|&(_, index)| index);
        for (_, index) in removal_plans.into_iter().rev() {
            self.slots.remove(index);
        }

        Ok(VanishedOutcome {
            removals,
            unmatched_uids,
        })
    }

    fn apply_live_vanished_sorted(&mut self, uids: Vec<u32>) -> Result<VanishedOutcome> {
        if uids.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(protocol(
                "live VANISHED contains a duplicate UID and cannot be counted unambiguously",
            ));
        }

        let known_positions = self.known_positions();
        let mut used_unknown_slots = BTreeSet::new();
        let mut removal_plans = Vec::new();

        for uid in uids {
            if let Some(&index) = known_positions.get(&uid) {
                removal_plans.push((uid, index, true));
                continue;
            }

            let (start, end) = self.unknown_candidate_range(uid);
            let Some(index) = (start..end)
                .find(|&index| self.slots[index].is_none() && !used_unknown_slots.contains(&index))
            else {
                return Err(protocol(format!(
                    "live VANISHED UID {uid} does not match a known UID or a UID-orderable unknown slot"
                )));
            };
            used_unknown_slots.insert(index);
            removal_plans.push((uid, index, false));
        }

        removal_plans.sort_unstable_by_key(|&(_, index, _)| index);
        if removal_plans.windows(2).any(|pair| pair[0].1 == pair[1].1) {
            return Err(protocol(
                "live VANISHED removal planning selected the same slot twice",
            ));
        }

        let mut ordered_plans = removal_plans;
        ordered_plans.sort_unstable_by_key(|&(uid, _, _)| uid);
        let removals = ordered_plans
            .iter()
            .map(|&(uid, index, known)| {
                if known {
                    VanishedRemoval::Known {
                        uid,
                        sequence_number: sequence_number_from_index(index),
                    }
                } else {
                    VanishedRemoval::UnknownPosition { uid }
                }
            })
            .collect();

        ordered_plans.sort_unstable_by_key(|&(_, index, _)| index);
        for (_, index, _) in ordered_plans.into_iter().rev() {
            self.slots.remove(index);
        }

        Ok(VanishedOutcome {
            removals,
            unmatched_uids: Vec::new(),
        })
    }

    fn known_positions(&self) -> BTreeMap<u32, usize> {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(index, slot)| slot.map(|uid| (uid, index)))
            .collect()
    }

    fn unknown_candidate_range(&self, uid: u32) -> (usize, usize) {
        let mut lower = 0;
        let mut upper = self.slots.len();
        for (index, slot) in self.slots.iter().enumerate() {
            let Some(known) = slot else {
                continue;
            };
            if *known < uid {
                lower = index + 1;
            } else if *known > uid {
                upper = index;
                break;
            }
        }
        (lower, upper)
    }

    /// Apply one typed event to the mapping.
    pub fn apply_event(
        &mut self,
        event: &UidMapEvent,
        expansion_limit: usize,
    ) -> Result<UidMapEventOutcome> {
        match event {
            UidMapEvent::Exists(count) => Ok(UidMapEventOutcome::Exists {
                added: self.apply_exists(*count)?,
            }),
            UidMapEvent::Expunge(sequence_number) => Ok(UidMapEventOutcome::Expunge {
                uid: self.apply_expunge(*sequence_number)?,
            }),
            UidMapEvent::Vanished(vanished) => Ok(UidMapEventOutcome::Vanished(
                self.apply_vanished(vanished, expansion_limit)?,
            )),
            UidMapEvent::FetchUid {
                sequence_number,
                uid,
            } => Ok(UidMapEventOutcome::FetchUid(
                self.insert_uid(*sequence_number, *uid)?,
            )),
        }
    }

    /// Apply a batch of live events atomically in wire order.
    ///
    /// The method first applies the batch to a copy and replaces `self` only if
    /// every event succeeds. This transactional behavior is intentionally
    /// conservative and costs one copy of the mapping. Callers that use
    /// individual event application instead must treat any reconciliation error
    /// as invalidating the mapping.
    ///
    /// VANISHED (EARLIER) is deliberately rejected here. It is not a live
    /// positional event: it reconstructs history that predates the current
    /// response snapshot in SELECT/EXAMINE (QRESYNC) or UID FETCH (VANISHED),
    /// so it must be partitioned and applied through the caller's explicit
    /// resynchronization procedure before interpreting current-position FETCH
    /// evidence.
    pub fn apply_batch(
        &mut self,
        events: &[UidMapEvent],
        expansion_limit: usize,
    ) -> Result<Vec<UidMapEventOutcome>> {
        if events
            .iter()
            .any(|event| matches!(event, UidMapEvent::Vanished(vanished) if vanished.earlier))
        {
            return Err(invalid_input(
                "VANISHED (EARLIER) must be reconciled separately from live wire-order events",
            ));
        }

        let mut working = self.clone();
        let mut outcomes = Vec::with_capacity(events.len());
        for event in events {
            outcomes.push(working.apply_event(event, expansion_limit)?);
        }
        *self = working;
        Ok(outcomes)
    }
}

fn extract_fetch_uid(fetch: &FetchResponse) -> Result<Option<u32>> {
    let mut uid = None;
    for item in &fetch.items {
        if let FetchItem::Uid(item_uid) = item {
            match uid {
                None => uid = Some(*item_uid),
                Some(existing) if existing == *item_uid => {}
                Some(existing) => {
                    return Err(protocol(format!(
                        "FETCH response for sequence {} contains conflicting UIDs {existing} and {item_uid}",
                        fetch.sequence_number
                    )));
                }
            }
        }
    }
    Ok(uid)
}

/// RFC 7162 HIGHESTMODSEQ reconciliation state.
///
/// The tracker intentionally starts from `None` unless the caller supplies a
/// previously synchronized authoritative value. A missing baseline is never
/// manufactured from an individual FETCH MODSEQ value: per-message values can
/// advance an established baseline at a tagged command boundary, but they do
/// not prove that older changes were synchronized in the first place.
///
/// Feed exactly one complete batch of unsolicited responses per tagged command
/// boundary. In this client, [`CommandResult`] contains that batch for ordinary
/// commands. IDLE events should be accumulated through the tagged DONE
/// completion rather than applied one response at a time.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HighestModSeqTracker {
    value: Option<u64>,
}

impl HighestModSeqTracker {
    /// Create a tracker with an explicitly synchronized authoritative baseline.
    /// Use `None` when no trustworthy server HIGHESTMODSEQ baseline exists.
    pub fn new(value: Option<u64>) -> Self {
        Self { value }
    }

    pub fn value(&self) -> Option<u64> {
        self.value
    }

    /// Discard the tracked value because UIDVALIDITY changed or because the
    /// caller discarded the mailbox cache for another reason.
    pub fn clear(&mut self) {
        self.value = None;
    }

    /// Apply one complete unsolicited-response batch at a tagged command
    /// boundary.
    ///
    /// If any HIGHESTMODSEQ response code is present, the last such explicit
    /// value in wire order becomes the tracked value even when it is lower
    /// than per-message MODSEQ values or the prior baseline. Otherwise, the
    /// greatest FETCH MODSEQ in the batch may advance (but never lower or
    /// create) the existing baseline. NOMODSEQ clears the baseline as required
    /// by RFC 7162. NOMODSEQ and HIGHESTMODSEQ in one batch are contradictory
    /// and rejected.
    pub fn apply_batch(
        &mut self,
        responses: &[UntaggedResponse],
        tagged_code: Option<&ResponseCode>,
    ) -> Result<()> {
        let mut explicit_highest = None;
        let mut saw_nomodseq = false;
        let mut max_fetch_modseq = None;

        for response in responses {
            match response {
                UntaggedResponse::Fetch(fetch) => {
                    for item in &fetch.items {
                        if let FetchItem::ModSeq(modseq) = item {
                            max_fetch_modseq = Some(
                                max_fetch_modseq
                                    .map_or(*modseq, |current: u64| current.max(*modseq)),
                            );
                        }
                    }
                }
                UntaggedResponse::Status {
                    code: Some(code), ..
                } => match code {
                    ResponseCode::HighestModSeq(value) => explicit_highest = Some(*value),
                    ResponseCode::NoModSeq => saw_nomodseq = true,
                    _ => {}
                },
                _ => {}
            }
        }

        if let Some(code) = tagged_code {
            match code {
                ResponseCode::HighestModSeq(value) => explicit_highest = Some(*value),
                ResponseCode::NoModSeq => saw_nomodseq = true,
                _ => {}
            }
        }

        if saw_nomodseq && explicit_highest.is_some() {
            return Err(protocol(
                "one command batch contains contradictory NOMODSEQ and HIGHESTMODSEQ response codes",
            ));
        }
        if saw_nomodseq {
            self.value = None;
            return Ok(());
        }
        if let Some(value) = explicit_highest {
            self.value = Some(value);
            return Ok(());
        }
        if let (Some(current), Some(candidate)) = (self.value, max_fetch_modseq)
            && candidate > current
        {
            self.value = Some(candidate);
        }
        Ok(())
    }

    /// Apply the complete response batch represented by a client command
    /// result.
    pub fn apply_command_result(&mut self, result: &CommandResult) -> Result<()> {
        self.apply_batch(&result.responses, result.code.as_ref())
    }
}
