use kimchi::linearization::linearization_tokens;
use mina_curves::pasta::{Fp, Fq};
use wasm_bindgen::prelude::*;

/// The linearization of the Fp circuit polynomial as RPN tokens, serialized as
/// JSON. `feature_flags` is the JSON of an `Option<FeatureFlags>`, as for
/// [`linearization_tokens`].
#[wasm_bindgen]
pub fn fp_linearization_tokens(feature_flags: &str) -> Result<String, JsError> {
    let feature_flags = serde_json::from_str(feature_flags)
        .map_err(|e| JsError::new(&format!("fp_linearization_tokens: {e}")))?;
    Ok(
        serde_json::to_string(&linearization_tokens::<Fp>(feature_flags))
            .expect("couldn't serialize linearization tokens"),
    )
}

/// The linearization of the Fq circuit polynomial as RPN tokens, serialized as
/// JSON. `feature_flags` is the JSON of an `Option<FeatureFlags>`, as for
/// [`linearization_tokens`].
#[wasm_bindgen]
pub fn fq_linearization_tokens(feature_flags: &str) -> Result<String, JsError> {
    let feature_flags = serde_json::from_str(feature_flags)
        .map_err(|e| JsError::new(&format!("fq_linearization_tokens: {e}")))?;
    Ok(
        serde_json::to_string(&linearization_tokens::<Fq>(feature_flags))
            .expect("couldn't serialize linearization tokens"),
    )
}
