use imap_rs::{
    FetchItem, FetchResponse, FetchUidObservation, HighestModSeqTracker, ResponseCode, SequenceSet,
    Status, UidMap, UidMapEvent, UidMapEventOutcome, UntaggedResponse, Vanished, VanishedRemoval,
};
use pretty_assertions::assert_eq;

const MAX_ENTRIES: usize = 128;
const EXPANSION_LIMIT: usize = 128;

fn map_from_uids(uids: &[u32]) -> UidMap {
    UidMap::from_uids(uids.iter().copied(), MAX_ENTRIES).expect("valid test UID map")
}

fn slots(map: &UidMap) -> Vec<Option<u32>> {
    map.slots().collect()
}

fn vanished(earlier: bool, uids: &str) -> Vanished {
    Vanished {
        earlier,
        uids: SequenceSet::parse(uids).expect("valid VANISHED test set"),
    }
}

fn fetch(sequence_number: u32, items: Vec<FetchItem>) -> FetchResponse {
    FetchResponse {
        sequence_number,
        items,
    }
}

fn modseq_fetch(sequence_number: u32, modseq: u64) -> UntaggedResponse {
    UntaggedResponse::Fetch(fetch(sequence_number, vec![FetchItem::ModSeq(modseq)]))
}

fn untagged_highest_modseq(value: u64) -> UntaggedResponse {
    UntaggedResponse::Status {
        status: Status::Ok,
        code: Some(ResponseCode::HighestModSeq(value)),
        text: "highest".into(),
    }
}

#[test]
fn uid_map_construction_validates_order_zero_and_limit() {
    let map = map_from_uids(&[1, 3, 7]);
    assert_eq!(map.len(), 3);
    assert!(map.is_complete());
    assert_eq!(map.sequence_of_uid(3), Some(2));
    assert_eq!(slots(&map), vec![Some(1), Some(3), Some(7)]);

    assert!(UidMap::from_uids([0], MAX_ENTRIES).is_err());
    assert!(UidMap::from_uids([3, 3], MAX_ENTRIES).is_err());
    assert!(UidMap::from_uids([4, 3], MAX_ENTRIES).is_err());
    assert!(UidMap::from_uids([1, 2, 3], 2).is_err());
}

#[test]
fn unknown_count_constructor_uses_explicit_memory_bound() {
    let map = UidMap::with_unknown_count(3, 3).expect("count within bound");
    assert_eq!(slots(&map), vec![None, None, None]);
    assert_eq!(map.unknown_count(), 3);
    assert!(!map.is_complete());

    assert!(UidMap::with_unknown_count(4, 3).is_err());
}

#[test]
fn insert_uid_records_confirms_and_rejects_unsafe_conflicts() {
    let mut map = UidMap::with_unknown_count(3, MAX_ENTRIES).expect("unknown slots");
    assert_eq!(
        map.insert_uid(2, 20).expect("insert middle UID"),
        FetchUidObservation::Recorded {
            sequence_number: 2,
            uid: 20
        }
    );
    assert_eq!(
        map.insert_uid(1, 10).expect("insert ordered preceding UID"),
        FetchUidObservation::Recorded {
            sequence_number: 1,
            uid: 10
        }
    );
    assert_eq!(
        map.insert_uid(1, 10).expect("same evidence is idempotent"),
        FetchUidObservation::Confirmed {
            sequence_number: 1,
            uid: 10
        }
    );
    assert_eq!(
        map.insert_uid(3, 30).expect("insert ordered following UID"),
        FetchUidObservation::Recorded {
            sequence_number: 3,
            uid: 30
        }
    );

    assert!(map.insert_uid(1, 11).is_err());
    assert!(map.insert_uid(2, 20).is_ok());
    assert!(map.insert_uid(4, 40).is_err());
    assert!(map.insert_uid(0, 40).is_err());
    assert!(map.insert_uid(1, 0).is_err());
    assert_eq!(slots(&map), vec![Some(10), Some(20), Some(30)]);

    let mut reordered = UidMap::with_unknown_count(2, MAX_ENTRIES).expect("unknown slots");
    reordered.insert_uid(2, 20).expect("insert upper UID");
    assert!(reordered.insert_uid(1, 25).is_err());
}

#[test]
fn known_uid_and_sequence_match_sets_are_compact_and_corresponding() {
    let map = map_from_uids(&[10, 20, 30, 31]);
    assert_eq!(
        map.known_uid_set().expect("known UIDs").as_str(),
        "10,20,30:31"
    );

    let (sequences, uids) = map
        .sequence_match_data(&[1, 3, 4])
        .expect("valid sequence-match positions")
        .expect("non-empty sequence-match data");
    assert_eq!(sequences.as_str(), "1,3:4");
    assert_eq!(uids.as_str(), "10,30:31");

    let (all_sequences, all_uids) = map
        .complete_sequence_match_data()
        .expect("complete sequence-match data")
        .expect("non-empty complete data");
    assert_eq!(all_sequences.as_str(), "1:4");
    assert_eq!(all_uids.as_str(), "10,20,30:31");

    assert!(map.sequence_match_data(&[]).expect("empty input").is_none());
    assert!(map.sequence_match_data(&[2, 2]).is_err());
    assert!(map.sequence_match_data(&[3, 2]).is_err());
    assert!(map.sequence_match_data(&[5]).is_err());

    let mut incomplete = UidMap::with_unknown_count(2, MAX_ENTRIES).expect("unknown slots");
    incomplete.insert_uid(1, 10).expect("insert UID");
    assert!(incomplete.sequence_match_data(&[2]).is_err());
}

#[test]
fn qresync_selection_uses_explicit_epoch_and_compact_cache_sets() {
    let map = map_from_uids(&[10, 20, 30, 31]);
    let selection = map
        .qresync_selection(77, 12345, Some(&[1, 3, 4]))
        .expect("valid QRESYNC selection");

    assert_eq!(selection.uid_validity, 77);
    assert_eq!(selection.highest_modseq, 12345);
    assert_eq!(
        selection.known_uids.expect("known UID set").as_str(),
        "10,20,30:31"
    );
    let (sequences, uids) = selection.sequence_match_data.expect("match data");
    assert_eq!(sequences.as_str(), "1,3:4");
    assert_eq!(uids.as_str(), "10,30:31");

    assert!(map.qresync_selection(0, 12345, None).is_err());
    assert!(map.qresync_selection(77, 0, None).is_err());
    assert!(
        map.qresync_selection(77, 9_223_372_036_854_775_808, None)
            .is_err()
    );
}

#[test]
fn exists_appends_only_unknown_tail_slots_and_never_truncates() {
    let mut map = map_from_uids(&[10, 20]);
    assert_eq!(map.apply_exists(2).expect("unchanged count"), 0);
    assert_eq!(map.apply_exists(4).expect("growing count"), 2);
    assert_eq!(slots(&map), vec![Some(10), Some(20), None, None]);

    assert!(map.apply_exists(3).is_err());
    assert_eq!(slots(&map), vec![Some(10), Some(20), None, None]);

    let mut bounded = UidMap::new(2);
    assert!(bounded.apply_exists(3).is_err());
    assert!(bounded.is_empty());
}

#[test]
fn successive_expunge_events_apply_immediate_renumbering() {
    let mut map = map_from_uids(&[11, 22, 33, 44]);
    assert_eq!(map.apply_expunge(2).expect("first expunge"), Some(22));
    assert_eq!(map.apply_expunge(2).expect("renumbered expunge"), Some(33));
    assert_eq!(slots(&map), vec![Some(11), Some(44)]);

    assert!(map.apply_expunge(3).is_err());
    assert_eq!(slots(&map), vec![Some(11), Some(44)]);
}

#[test]
fn live_vanished_removes_known_uids_without_sequence_expansion_ambiguity() {
    let mut map = map_from_uids(&[10, 20, 21, 22, 40]);
    let outcome = map
        .apply_vanished(&vanished(false, "20:22"), EXPANSION_LIMIT)
        .expect("live VANISHED should reconcile");

    assert_eq!(
        outcome.removals,
        vec![
            VanishedRemoval::Known {
                uid: 20,
                sequence_number: 2
            },
            VanishedRemoval::Known {
                uid: 21,
                sequence_number: 3
            },
            VanishedRemoval::Known {
                uid: 22,
                sequence_number: 4
            }
        ]
    );
    assert!(outcome.unmatched_uids.is_empty());
    assert_eq!(slots(&map), vec![Some(10), Some(40)]);
}

#[test]
fn live_vanished_can_remove_uid_orderable_unknown_slots_without_inventing_positions() {
    let mut map = UidMap::with_unknown_count(4, MAX_ENTRIES).expect("unknown slots");
    map.insert_uid(1, 10).expect("lower boundary");
    map.insert_uid(4, 40).expect("upper boundary");

    let outcome = map
        .apply_vanished(&vanished(false, "15"), EXPANSION_LIMIT)
        .expect("unknown slot should satisfy live VANISHED");
    assert_eq!(
        outcome.removals,
        vec![VanishedRemoval::UnknownPosition { uid: 15 }]
    );
    assert_eq!(slots(&map), vec![Some(10), None, Some(40)]);
    assert_eq!(map.unknown_count(), 1);

    let mut two_unknown = UidMap::with_unknown_count(4, MAX_ENTRIES).expect("unknown slots");
    two_unknown.insert_uid(1, 10).expect("lower boundary");
    two_unknown.insert_uid(4, 40).expect("upper boundary");
    let outcome = two_unknown
        .apply_vanished(&vanished(false, "15:16"), EXPANSION_LIMIT)
        .expect("two unknown slots should satisfy two live removals");
    assert_eq!(
        outcome.removals,
        vec![
            VanishedRemoval::UnknownPosition { uid: 15 },
            VanishedRemoval::UnknownPosition { uid: 16 }
        ]
    );
    assert_eq!(slots(&two_unknown), vec![Some(10), Some(40)]);
}

#[test]
fn live_vanished_rejects_unplaceable_or_duplicate_uids_without_mutation() {
    let mut complete = map_from_uids(&[10, 20]);
    assert!(
        complete
            .apply_vanished(&vanished(false, "15"), EXPANSION_LIMIT)
            .is_err()
    );
    assert_eq!(slots(&complete), vec![Some(10), Some(20)]);

    let mut no_candidate_in_interval = UidMap::with_unknown_count(3, MAX_ENTRIES).expect("slots");
    no_candidate_in_interval.insert_uid(1, 10).expect("lower");
    no_candidate_in_interval.insert_uid(2, 20).expect("upper");
    assert!(
        no_candidate_in_interval
            .apply_vanished(&vanished(false, "15"), EXPANSION_LIMIT)
            .is_err()
    );
    assert_eq!(
        slots(&no_candidate_in_interval),
        vec![Some(10), Some(20), None]
    );

    let mut duplicate = UidMap::with_unknown_count(2, MAX_ENTRIES).expect("slots");
    assert!(
        duplicate
            .apply_vanished(&vanished(false, "15,15"), EXPANSION_LIMIT)
            .is_err()
    );
    assert_eq!(slots(&duplicate), vec![None, None]);
}

#[test]
fn vanished_expansion_limit_is_enforced_before_mutation() {
    let mut map = map_from_uids(&[10, 20]);
    assert!(map.apply_vanished(&vanished(false, "15:20"), 2).is_err());
    assert_eq!(slots(&map), vec![Some(10), Some(20)]);
}

#[test]
fn vanished_earlier_removes_only_known_uids_and_preserves_unknown_slots() {
    let mut map = UidMap::with_unknown_count(4, MAX_ENTRIES).expect("unknown slots");
    map.insert_uid(1, 10).expect("UID 10");
    map.insert_uid(3, 30).expect("UID 30");

    let outcome = map
        .apply_vanished(&vanished(true, "15,30,30,40"), EXPANSION_LIMIT)
        .expect("VANISHED EARLIER should reconcile idempotently");
    assert_eq!(
        outcome.removals,
        vec![VanishedRemoval::Known {
            uid: 30,
            sequence_number: 3
        }]
    );
    assert_eq!(outcome.unmatched_uids, vec![15, 40]);
    assert_eq!(slots(&map), vec![Some(10), None, None]);
}

#[test]
fn qresync_rebase_removes_history_before_interpreting_current_exists() {
    let mut map = map_from_uids(&[10, 20, 30, 40]);
    let outcome = map
        .rebase_after_qresync(3, &[vanished(true, "20:30")], EXPANSION_LIMIT)
        .expect("complete QRESYNC rebase");

    assert_eq!(outcome.added_unknown, 1);
    assert_eq!(outcome.vanished.len(), 1);
    assert_eq!(slots(&map), vec![Some(10), Some(40), None]);
}

#[test]
fn qresync_rebase_is_strict_and_atomic() {
    let mut incomplete = UidMap::with_unknown_count(2, MAX_ENTRIES).expect("unknown slots");
    incomplete.insert_uid(1, 10).expect("insert one UID");
    assert!(
        incomplete
            .rebase_after_qresync(2, &[vanished(true, "20")], EXPANSION_LIMIT)
            .is_err()
    );
    assert_eq!(slots(&incomplete), vec![Some(10), None]);

    let mut map = map_from_uids(&[10, 20]);
    assert!(
        map.rebase_after_qresync(2, &[vanished(false, "20")], EXPANSION_LIMIT)
            .is_err()
    );
    assert!(
        map.rebase_after_qresync(1, &[vanished(true, "99")], EXPANSION_LIMIT)
            .is_err()
    );
    assert_eq!(slots(&map), vec![Some(10), Some(20)]);
}

#[test]
fn event_batches_reject_historical_vanished_without_mutation() {
    let mut map = map_from_uids(&[10, 20, 30]);
    let events = vec![
        UidMapEvent::Vanished(vanished(true, "20")),
        UidMapEvent::Expunge(2),
    ];
    assert!(map.apply_batch(&events, EXPANSION_LIMIT).is_err());
    assert_eq!(slots(&map), vec![Some(10), Some(20), Some(30)]);
}

#[test]
fn observe_fetch_records_uid_evidence_and_ignores_absent_uids() {
    let mut map = UidMap::with_unknown_count(2, MAX_ENTRIES).expect("unknown slots");
    assert_eq!(
        map.observe_fetch(&fetch(1, vec![FetchItem::Flags(vec![])]))
            .expect("missing UID is not an error"),
        FetchUidObservation::Missing
    );
    assert_eq!(
        map.observe_fetch(&fetch(1, vec![FetchItem::Uid(10), FetchItem::ModSeq(100)]))
            .expect("UID evidence should insert"),
        FetchUidObservation::Recorded {
            sequence_number: 1,
            uid: 10
        }
    );

    let conflicting = fetch(1, vec![FetchItem::Uid(10), FetchItem::Uid(11)]);
    assert!(map.observe_fetch(&conflicting).is_err());
}

#[test]
fn event_batches_apply_wire_order_and_are_atomic_on_error() {
    let mut map = map_from_uids(&[10, 20]);
    let events = vec![
        UidMapEvent::Exists(4),
        UidMapEvent::FetchUid {
            sequence_number: 3,
            uid: 30,
        },
        UidMapEvent::Vanished(vanished(false, "40")),
    ];
    let outcomes = map
        .apply_batch(&events, EXPANSION_LIMIT)
        .expect("valid event batch");
    assert_eq!(outcomes.len(), 3);
    assert!(matches!(
        outcomes[0],
        UidMapEventOutcome::Exists { added: 2 }
    ));
    assert_eq!(slots(&map), vec![Some(10), Some(20), Some(30)]);

    let before = slots(&map);
    let invalid = vec![UidMapEvent::Exists(4), UidMapEvent::Expunge(99)];
    assert!(map.apply_batch(&invalid, EXPANSION_LIMIT).is_err());
    assert_eq!(slots(&map), before);
}

#[test]
fn uid_map_events_are_extracted_only_from_positional_untagged_responses() {
    assert_eq!(
        UidMapEvent::from_untagged(&UntaggedResponse::Exists(3)).expect("EXISTS extracts"),
        Some(UidMapEvent::Exists(3))
    );
    assert_eq!(
        UidMapEvent::from_untagged(&UntaggedResponse::Expunge(2)).expect("EXPUNGE extracts"),
        Some(UidMapEvent::Expunge(2))
    );

    let with_uid = UntaggedResponse::Fetch(fetch(2, vec![FetchItem::Uid(20)]));
    assert_eq!(
        UidMapEvent::from_untagged(&with_uid).expect("UID FETCH extracts"),
        Some(UidMapEvent::FetchUid {
            sequence_number: 2,
            uid: 20
        })
    );

    let no_uid = UntaggedResponse::Fetch(fetch(2, vec![FetchItem::Flags(vec![])]));
    assert_eq!(
        UidMapEvent::from_untagged(&no_uid).expect("UID-less FETCH is nonpositional"),
        None
    );
    assert_eq!(
        UidMapEvent::from_untagged(&UntaggedResponse::Recent(1)).expect("RECENT is nonpositional"),
        None
    );

    let conflicting =
        UntaggedResponse::Fetch(fetch(2, vec![FetchItem::Uid(20), FetchItem::Uid(21)]));
    assert!(UidMapEvent::from_untagged(&conflicting).is_err());

    let batch = vec![
        UntaggedResponse::Exists(4),
        UntaggedResponse::Recent(1),
        with_uid,
        no_uid,
        UntaggedResponse::Expunge(2),
    ];
    assert_eq!(
        UidMapEvent::from_untagged_batch(&batch).expect("batch extraction"),
        vec![
            UidMapEvent::Exists(4),
            UidMapEvent::FetchUid {
                sequence_number: 2,
                uid: 20
            },
            UidMapEvent::Expunge(2),
        ]
    );
}

#[test]
fn highest_modseq_explicit_values_win_even_when_lower_than_fetch_modseq() {
    let mut tracker = HighestModSeqTracker::new(Some(96));
    tracker
        .apply_batch(&[modseq_fetch(1, 103), untagged_highest_modseq(99)], None)
        .expect("valid HIGHESTMODSEQ batch");
    assert_eq!(tracker.value(), Some(99));

    tracker
        .apply_batch(
            &[untagged_highest_modseq(98), modseq_fetch(1, 104)],
            Some(&ResponseCode::HighestModSeq(99)),
        )
        .expect("tagged explicit value is the final explicit value");
    assert_eq!(tracker.value(), Some(99));
}

#[test]
fn highest_modseq_fetch_values_advance_only_an_existing_baseline_at_batch_boundary() {
    let mut tracker = HighestModSeqTracker::new(Some(100));
    tracker
        .apply_batch(&[modseq_fetch(1, 98), modseq_fetch(2, 103)], None)
        .expect("fetch MODSEQ batch");
    assert_eq!(tracker.value(), Some(103));

    tracker
        .apply_batch(&[modseq_fetch(1, 102)], None)
        .expect("lower fetch MODSEQ batch");
    assert_eq!(tracker.value(), Some(103));

    let mut no_baseline = HighestModSeqTracker::new(None);
    no_baseline
        .apply_batch(&[modseq_fetch(1, 500)], None)
        .expect("fetch without baseline is retained as unknown");
    assert_eq!(no_baseline.value(), None);

    no_baseline
        .apply_batch(&[untagged_highest_modseq(50)], None)
        .expect("explicit baseline");
    assert_eq!(no_baseline.value(), Some(50));
}

#[test]
fn highest_modseq_delayed_vanished_and_nomodseq_transitions() {
    let mut tracker = HighestModSeqTracker::new(Some(96));

    tracker
        .apply_batch(&[modseq_fetch(1, 103), untagged_highest_modseq(99)], None)
        .expect("first delayed-VANISHED command");
    assert_eq!(tracker.value(), Some(99));

    tracker
        .apply_batch(
            &[modseq_fetch(3, 104)],
            Some(&ResponseCode::HighestModSeq(99)),
        )
        .expect("second delayed-VANISHED command");
    assert_eq!(tracker.value(), Some(99));

    tracker
        .apply_batch(&[], Some(&ResponseCode::HighestModSeq(104)))
        .expect("delayed VANISHED completion");
    assert_eq!(tracker.value(), Some(104));

    tracker
        .apply_batch(&[], Some(&ResponseCode::NoModSeq))
        .expect("NOMODSEQ clears cached mod-sequence state");
    assert_eq!(tracker.value(), None);

    let mut contradictory = HighestModSeqTracker::new(Some(10));
    assert!(
        contradictory
            .apply_batch(
                &[untagged_highest_modseq(11)],
                Some(&ResponseCode::NoModSeq)
            )
            .is_err()
    );
    assert_eq!(contradictory.value(), Some(10));
}

#[test]
fn highest_modseq_command_result_uses_the_complete_wire_batch() {
    let mut tracker = HighestModSeqTracker::new(Some(96));
    let result = imap_rs::CommandResult {
        status: Status::Ok,
        code: Some(ResponseCode::HighestModSeq(99)),
        text: "done".into(),
        responses: vec![modseq_fetch(1, 103)],
    };

    tracker
        .apply_command_result(&result)
        .expect("complete command result");
    assert_eq!(tracker.value(), Some(99));

    tracker.clear();
    assert_eq!(tracker.value(), None);
}
