#[test]
fn development_ordinary_completion() {
    ordinary_completion_requires_original_review_and_cannot_replay();
}

#[test]
fn development_ordinary_native_power() {
    ordinary_power_requires_original_review_and_independent_physical_postconditions();
}

#[test]
fn development_root_retirement() {
    ordinary_root_power_requires_same_review_and_independent_absence();
}
