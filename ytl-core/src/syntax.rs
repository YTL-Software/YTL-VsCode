use rowan::Language;

// 1. Определяем типы узлов (Kind)
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum YtlKind {
    Root,
    Whitespace,
    Comment,
    Block,
    BlockName,
    BlockParents,
    BlockBody,
    Field,
    FieldName,
    FieldValue,
    ConstKeyword,
    Comma,
    Include,
    Realm,
    Reference,
    TemplateDecl,
    TemplateKeyword,
    TemplateName,
    TemplateParams,
    TemplateParam,
    TemplateCall,
    TemplateCallName,
    TemplateArgs,
    TemplateArg,
    TemplateParamTypeMarker,
    TemplateParamType,
    Error,
}

// 2. Реализуем трейт Language для rowan
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct YtlLanguage;

impl Language for YtlLanguage {
    type Kind = YtlKind;

    fn kind_from_raw(raw: rowan::SyntaxKind) -> Self::Kind {
        match raw.0 {
            0 => YtlKind::Root,
            1 => YtlKind::Whitespace,
            2 => YtlKind::Comment,
            3 => YtlKind::Block,
            4 => YtlKind::BlockName,
            5 => YtlKind::BlockParents,
            6 => YtlKind::BlockBody,
            7 => YtlKind::Field,
            8 => YtlKind::FieldName,
            9 => YtlKind::FieldValue,
            10 => YtlKind::ConstKeyword,
            11 => YtlKind::Comma,
            12 => YtlKind::Include,
            13 => YtlKind::Realm,
            14 => YtlKind::Reference,
            15 => YtlKind::TemplateDecl,
            16 => YtlKind::TemplateKeyword,
            17 => YtlKind::TemplateName,
            18 => YtlKind::TemplateParams,
            19 => YtlKind::TemplateParam,
            20 => YtlKind::TemplateCall,
            21 => YtlKind::TemplateCallName,
            22 => YtlKind::TemplateArgs,
            23 => YtlKind::TemplateArg,
            24 => YtlKind::TemplateParamTypeMarker,
            25 => YtlKind::TemplateParamType,
            _ => YtlKind::Error,
        }
    }

    fn kind_to_raw(kind: Self::Kind) -> rowan::SyntaxKind {
        // Обратное преобразование
        rowan::SyntaxKind(kind as u16)
    }
}

// 3. Алиас для SyntaxNode, чтобы не писать везде YtlLanguage
pub type SyntaxNode = rowan::SyntaxNode<YtlLanguage>;
