pub mod json;
pub mod yaml;

use crate::model::{ResolvedDocument, ResolvedValue};

pub(crate) enum InlinePlaceholder {
    Range {
        marker: String,
        min: f64,
        max: f64,
    },
    Vector2 {
        marker: String,
        x: f64,
        y: f64,
    },
    Vector3 {
        marker: String,
        x: f64,
        y: f64,
        z: f64,
    },
}

impl InlinePlaceholder {
    pub fn marker(&self) -> &str {
        match self {
            InlinePlaceholder::Range { marker, .. }
            | InlinePlaceholder::Vector2 { marker, .. }
            | InlinePlaceholder::Vector3 { marker, .. } => marker,
        }
    }
}

pub(crate) struct MaskedInline {
    pub document: ResolvedDocument,
    pub values: Vec<InlinePlaceholder>,
}

pub(crate) fn mask_inline(doc: &ResolvedDocument) -> MaskedInline {
    let base = "__YTL_INLINE_";
    let mut prefix = base.to_string();
    while document_contains_prefix(doc, &prefix) {
        prefix.push('_');
    }

    let mut document = doc.clone();
    let mut values = Vec::new();
    for value in document.root.values_mut() {
        mask_inline_in_value(value, &prefix, &mut values);
    }

    MaskedInline { document, values }
}

fn mask_inline_in_value(
    value: &mut ResolvedValue,
    prefix: &str,
    values: &mut Vec<InlinePlaceholder>,
) {
    match value {
        ResolvedValue::Range { min, max } => {
            let marker = format!("{prefix}{}__", values.len());
            values.push(InlinePlaceholder::Range {
                marker: marker.clone(),
                min: *min,
                max: *max,
            });
            *value = ResolvedValue::String(marker);
        }
        ResolvedValue::Vector2 { x, y } => {
            let marker = format!("{prefix}{}__", values.len());
            values.push(InlinePlaceholder::Vector2 {
                marker: marker.clone(),
                x: *x,
                y: *y,
            });
            *value = ResolvedValue::String(marker);
        }
        ResolvedValue::Vector3 { x, y, z } => {
            let marker = format!("{prefix}{}__", values.len());
            values.push(InlinePlaceholder::Vector3 {
                marker: marker.clone(),
                x: *x,
                y: *y,
                z: *z,
            });
            *value = ResolvedValue::String(marker);
        }
        ResolvedValue::Block(fields) => {
            for field in fields.values_mut() {
                mask_inline_in_value(&mut field.value, prefix, values);
            }
        }
        ResolvedValue::Array(items) => {
            for item in items {
                mask_inline_in_value(item, prefix, values);
            }
        }
        _ => {}
    }
}

fn document_contains_prefix(doc: &ResolvedDocument, prefix: &str) -> bool {
    doc.root.keys().any(|key| key.contains(prefix))
        || doc
            .root
            .values()
            .any(|value| value_contains_prefix(value, prefix))
}

fn value_contains_prefix(value: &ResolvedValue, prefix: &str) -> bool {
    match value {
        ResolvedValue::String(value) | ResolvedValue::Network(value) => value.contains(prefix),
        ResolvedValue::Block(fields) => {
            fields.keys().any(|key| key.contains(prefix))
                || fields
                    .values()
                    .any(|field| value_contains_prefix(&field.value, prefix))
        }
        ResolvedValue::Array(items) => items.iter().any(|item| value_contains_prefix(item, prefix)),
        _ => false,
    }
}
