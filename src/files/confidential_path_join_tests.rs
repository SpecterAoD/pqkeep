#![allow(clippy::unwrap_used)]
use super::*;
use crate::locked_owner_test_support::locked;

fn physical(state: &State<'_>) {
    locked(state);
    locked(&state.parts);
    locked(&state.part);
    locked(&state.output);
    locked(&state.need_separator);
    locked(&state.verbatim);
    locked(&state.capacity);
    #[cfg(windows)]
    {
        let mut query =
            SecretState::new(pqkeep_platform::memory_fixture::MemoryLockQuery::empty()).unwrap();
        let start = std::ptr::from_ref(state).addr();
        assert!(query.get_mut().is_locked(start).unwrap());
        assert!(
            query
                .get_mut()
                .is_locked(start + size_of_val(state) - 1)
                .unwrap()
        );
    }
}

#[test]
fn actual_component_iterator_and_output_record_are_prelocked_before_population() {
    let base = ConfidentialPath::from_path(std::path::Path::new("public/root")).unwrap();
    let mut state = empty_state().unwrap();
    physical(state.get());
    prepare(state.get_mut(), &base, OsStr::new("leaf")).unwrap();
    physical(state.get());
    assert!(state.get().parts.is_some());
    assert!(state.get().part.is_some());
    assert!(state.get().output.is_some());
    let address = std::ptr::from_ref(state.get());
    let mut moved = Box::new(state);
    assert!(std::ptr::eq(address, std::ptr::from_ref(moved.get())));
    moved.get_mut().zeroize();
    physical(moved.get());
    assert!(moved.get().parts.is_none() && moved.get().part.is_none());
    assert!(moved.get().output.is_none());
}
