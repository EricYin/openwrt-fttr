//! A: optical bridge adapter selection, independent of management transports.
pub use fttr_core::adapters::omci as available;

pub fn validate(id: &str) -> Result<(), String> {
    available()
        .iter()
        .any(|entry| entry.id == id)
        .then_some(())
        .ok_or_else(|| format!("OMCI adapter unavailable: {id}"))
}
