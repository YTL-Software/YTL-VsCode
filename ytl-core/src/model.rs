use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

pub type BlockFields = IndexMap<String, ResolvedField>;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(transparent)]
pub struct ResolvedDocument {
    pub root: IndexMap<String, ResolvedValue>,
}

impl ResolvedDocument {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn root(&self) -> &IndexMap<String, ResolvedValue> {
        &self.root
    }

    pub fn get(&self, name: &str) -> Option<&ResolvedValue> {
        self.root.get(name)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ResolvedField {
    pub value: ResolvedValue,
    #[serde(skip)]
    pub is_const: bool,
}

impl ResolvedField {
    pub fn new(value: ResolvedValue) -> Self {
        Self {
            value,
            is_const: false,
        }
    }

    pub fn constant(value: ResolvedValue) -> Self {
        Self {
            value,
            is_const: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ResolvedValue {
    String(String),
    Integer(i64),
    Float(f64),
    Bool(bool),
    Null,
    Network(String),
    Vector2 { x: f64, y: f64 },
    Vector3 { x: f64, y: f64, z: f64 },
    Rgba { r: u8, g: u8, b: u8, a: u8 },
    Range { min: f64, max: f64 },
    Percentage(f64),
    Block(BlockFields),
    Array(Vec<ResolvedValue>),
}

impl ResolvedValue {
    pub fn as_block(&self) -> Option<&BlockFields> {
        match self {
            ResolvedValue::Block(fields) => Some(fields),
            _ => None,
        }
    }

    pub fn as_block_mut(&mut self) -> Option<&mut BlockFields> {
        match self {
            ResolvedValue::Block(fields) => Some(fields),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[ResolvedValue]> {
        match self {
            ResolvedValue::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            ResolvedValue::String(value) | ResolvedValue::Network(value) => Some(value),
            _ => None,
        }
    }
}
