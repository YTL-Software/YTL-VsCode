// src/lib.rs

// 1. Объявляем модули, которые лежат внутри src/
pub mod append;
pub mod cli_security;
pub mod cst_parser;
pub mod cst_validator;
pub mod directives;
pub mod export;
pub mod formatter;

pub use export::json::to_json_string;
pub use export::yaml::to_yaml_string;
pub mod lexer;
pub mod locales;
pub mod model;
pub mod resolver;
pub mod security;
pub mod security_docs;
pub mod security_helpers;
pub mod symbols;
pub mod syntax;
pub mod templates;
pub mod utils;
pub mod validators;
pub mod warden;
// 2. Объявляем модуль network_db, если он лежит В КОРНЕ проекта
// Если папку network_db перенести в src/network_db, то пишем просто `pub mod network_db;`
#[path = "../network_db/mod.rs"]
pub mod network_db;
