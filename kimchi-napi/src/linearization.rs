use kimchi::linearization::linearization_tokens;
use mina_curves::pasta::{Fp, Fq};
use napi::bindgen_prelude::*;
use napi_derive::napi;

/// The linearization of the Fp circuit polynomial as RPN tokens, serialized as
/// JSON. `feature_flags` is the JSON of an `Option<FeatureFlags>`, as for
/// [`linearization_tokens`].
#[napi(js_name = "fp_linearization_tokens")]
pub fn fp_linearization_tokens(feature_flags: String) -> Result<String> {
    let feature_flags = serde_json::from_str(&feature_flags)
        .map_err(|e| Error::new(Status::InvalidArg, format!("fp_linearization_tokens: {e}")))?;
    Ok(
        serde_json::to_string(&linearization_tokens::<Fp>(feature_flags))
            .expect("couldn't serialize linearization tokens"),
    )
}

/// The linearization of the Fq circuit polynomial as RPN tokens, serialized as
/// JSON. `feature_flags` is the JSON of an `Option<FeatureFlags>`, as for
/// [`linearization_tokens`].
#[napi(js_name = "fq_linearization_tokens")]
pub fn fq_linearization_tokens(feature_flags: String) -> Result<String> {
    let feature_flags = serde_json::from_str(&feature_flags)
        .map_err(|e| Error::new(Status::InvalidArg, format!("fq_linearization_tokens: {e}")))?;
    Ok(
        serde_json::to_string(&linearization_tokens::<Fq>(feature_flags))
            .expect("couldn't serialize linearization tokens"),
    )
}
