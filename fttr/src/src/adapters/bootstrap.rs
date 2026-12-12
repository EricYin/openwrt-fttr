//! B: one selected bootstrap strategy may perform multiple verified steps.
pub use fttr_core::adapters::bootstrap as available;

pub fn validate(id: &str) -> Result<(), String> {
    if !available().iter().any(|entry| entry.id == id) {
        return Err(format!("bootstrap adapter unavailable: {id}"));
    }
    Ok(())
}
