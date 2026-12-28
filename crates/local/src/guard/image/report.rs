//! Bind Trivy's image-specific report envelope to the frozen archive.
use super::{Result, archive::Saved};
use crate::guard::trivy_os::BAD;
use concierge_core::read_json;
use serde_json::Value;

pub(super) fn envelope(json: &[u8], path: &str, saved: &Saved) -> Result<Value> {
    let value = read_json(json).map_err(|_| BAD)?;
    let meta = &value["Metadata"];
    if value["SchemaVersion"] != 2
        || value["ArtifactType"] != "container_image"
        || value["ArtifactName"] != path
        || value["Trivy"]["Version"] != "0.77.0"
        || meta["ImageID"] != saved.identity.config_sha256
        || meta["ImageConfig"]["os"] != "linux"
        || meta["ImageConfig"]["architecture"] != saved.architecture
        || meta["DiffIDs"].as_array().is_none_or(|ids| {
            !ids.iter()
                .map(Value::as_str)
                .eq(saved.diff_ids.iter().map(|s| Some(s.as_str())))
        })
    {
        return Err(BAD);
    }
    Ok(value)
}
