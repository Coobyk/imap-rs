use imap_rs::{Error, MAX_QUOTA_VALUE, QuotaLimit, QuotaResource, QuotaResourceName, SequenceSet};

#[test]
fn sequence_set_expansion_preserves_wire_parts_and_reversed_range_direction() {
    let set = SequenceSet::parse("2,4:5").expect("valid sequence-set");
    assert_eq!(
        set.expand_bounded(3).expect("expansion should fit"),
        vec![2, 4, 5]
    );

    let reversed = SequenceSet::parse("5:4").expect("valid sequence-set");
    assert_eq!(
        reversed.expand_bounded(2).expect("expansion should fit"),
        vec![4, 5]
    );

    let duplicates = SequenceSet::parse("3,1:2,2").expect("valid sequence-set");
    assert_eq!(
        duplicates
            .expand_bounded(4)
            .expect("duplicate entries should fit"),
        vec![3, 1, 2, 2]
    );
}

#[test]
fn sequence_set_expansion_enforces_cumulative_limit() {
    let set = SequenceSet::parse("1:2,3").expect("valid sequence-set");
    assert_eq!(
        set.expand_bounded(3).expect("exact limit should fit"),
        vec![1, 2, 3]
    );
    assert!(set.expand_bounded(2).is_err());
    assert!(set.expand_bounded(0).is_err());

    let huge = SequenceSet::parse("1:4294967295").expect("valid sequence-set");
    assert!(huge.expand_bounded(100_000).is_err());
}

#[test]
fn sequence_set_wildcard_expansion_requires_an_explicit_value() {
    let set = SequenceSet::parse("*:8,12").expect("valid sequence-set");
    assert!(set.contains_star());
    assert!(set.expand_bounded(10).is_err());
    assert!(set.expand_with_star(0, 10).is_err());
    assert_eq!(
        set.expand_with_star(10, 10)
            .expect("star expansion should fit"),
        vec![8, 9, 10, 12]
    );
}

#[test]
fn sequence_set_expansion_errors_are_caller_input_errors() {
    let set = SequenceSet::parse("1:*").expect("valid sequence-set");
    match set.expand_bounded(10) {
        Err(Error::InvalidInput(message)) => assert!(message.contains("'*'")),
        other => panic!("expected invalid-input expansion error, got {other:?}"),
    }
}

#[test]
fn quota_resource_names_type_known_names_and_preserve_unknown_names() {
    assert_eq!(
        QuotaResourceName::parse("storage").expect("known resource"),
        QuotaResourceName::Storage
    );
    assert_eq!(
        QuotaResourceName::parse("annotation-storage").expect("known resource"),
        QuotaResourceName::AnnotationStorage
    );
    assert_eq!(
        QuotaResourceName::parse("X-Custom_Resource").expect("extension resource"),
        QuotaResourceName::Extension("X-Custom_Resource".to_owned())
    );
    assert_eq!(
        QuotaResourceName::parse("X-Custom_Resource")
            .expect("extension resource")
            .as_str(),
        "X-Custom_Resource"
    );
}

#[test]
fn quota_values_accept_zero_and_63_bit_maximum_but_reject_overflow() {
    QuotaResource::new(QuotaResourceName::Storage, 0, 0).expect("zero quota values are valid");
    QuotaResource::new(QuotaResourceName::Storage, MAX_QUOTA_VALUE, MAX_QUOTA_VALUE)
        .expect("maximum quota values are valid");
    QuotaLimit::new(QuotaResourceName::Message, MAX_QUOTA_VALUE)
        .expect("maximum quota limit is valid");

    assert!(matches!(
        QuotaResource::new(QuotaResourceName::Storage, MAX_QUOTA_VALUE + 1, 0),
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        QuotaResource::new(QuotaResourceName::Storage, 0, MAX_QUOTA_VALUE + 1),
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        QuotaLimit::new(QuotaResourceName::Message, MAX_QUOTA_VALUE + 1),
        Err(Error::InvalidInput(_))
    ));
}
