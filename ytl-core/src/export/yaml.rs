use serde_norway::Error;

use crate::model::ResolvedDocument;

use super::{InlinePlaceholder, mask_inline};

pub fn to_yaml_string(doc: &ResolvedDocument) -> Result<String, Error> {
    let masked = mask_inline(doc);
    let mut yaml = serde_norway::to_string(&masked.document)?;
    for value in &masked.values {
        let replacement = format_yaml_inline(value)?;
        yaml = yaml.replace(value.marker(), &replacement);
    }
    Ok(yaml)
}

fn format_yaml_inline(value: &InlinePlaceholder) -> Result<String, Error> {
    match value {
        InlinePlaceholder::Range { min, max, .. } => {
            let min = format_yaml_number(*min)?;
            let max = format_yaml_number(*max)?;
            Ok(format!("{{ min: {min}, max: {max} }}"))
        }
        InlinePlaceholder::Vector2 { x, y, .. } => {
            let x = format_yaml_number(*x)?;
            let y = format_yaml_number(*y)?;
            Ok(format!("{{ x: {x}, y: {y} }}"))
        }
        InlinePlaceholder::Vector3 { x, y, z, .. } => {
            let x = format_yaml_number(*x)?;
            let y = format_yaml_number(*y)?;
            let z = format_yaml_number(*z)?;
            Ok(format!("{{ x: {x}, y: {y}, z: {z} }}"))
        }
    }
}

fn format_yaml_number(value: f64) -> Result<String, Error> {
    let rendered = serde_norway::to_string(&value)?;
    Ok(rendered.trim_end_matches('\n').to_string())
}