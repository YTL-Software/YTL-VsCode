use serde_json::Value;

use crate::model::ResolvedDocument;

use super::{InlinePlaceholder, mask_inline};

pub fn to_json_value(doc: &ResolvedDocument) -> Result<Value, serde_json::Error> {
    serde_json::to_value(doc)
}

pub fn to_json_string(doc: &ResolvedDocument, pretty: bool) -> String {
    if pretty {
        try_to_pretty_json_string(doc).unwrap_or_else(|_| "{}".to_string())
    } else {
        serde_json::to_string(doc).unwrap_or_else(|_| "{}".to_string())
    }
}

pub fn try_to_json_string(
    doc: &ResolvedDocument,
    pretty: bool,
) -> Result<String, serde_json::Error> {
    if pretty {
        try_to_pretty_json_string(doc)
    } else {
        serde_json::to_string(doc)
    }
}

fn try_to_pretty_json_string(doc: &ResolvedDocument) -> Result<String, serde_json::Error> {
    let masked = mask_inline(doc);
    let mut json = serde_json::to_string_pretty(&masked.document)?;
    for value in &masked.values {
        let marker = format!("\"{}\"", value.marker());
        let replacement = format_json_inline(value)?;
        json = json.replace(&marker, &replacement);
    }
    Ok(json)
}

fn format_json_inline(value: &InlinePlaceholder) -> Result<String, serde_json::Error> {
    match value {
        InlinePlaceholder::Range { min, max, .. } => {
            let min = serde_json::to_string(min)?;
            let max = serde_json::to_string(max)?;
            Ok(format!("{{ \"min\": {min}, \"max\": {max} }}"))
        }
        InlinePlaceholder::Vector2 { x, y, .. } => {
            let x = serde_json::to_string(x)?;
            let y = serde_json::to_string(y)?;
            Ok(format!("{{ \"x\": {x}, \"y\": {y} }}"))
        }
        InlinePlaceholder::Vector3 { x, y, z, .. } => {
            let x = serde_json::to_string(x)?;
            let y = serde_json::to_string(y)?;
            let z = serde_json::to_string(z)?;
            Ok(format!("{{ \"x\": {x}, \"y\": {y}, \"z\": {z} }}"))
        }
    }
}