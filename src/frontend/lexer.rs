pub(crate) const ESCAPED_OPEN_BRACE: char = '\u{e000}';
pub(crate) const ESCAPED_CLOSE_BRACE: char = '\u{e001}';

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub line: usize,
    pub col: usize,
}

impl Span {
    pub fn new(line: usize, col: usize) -> Self {
        Self { line, col }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum TokenKind {
    Ident(String),
    Int(i64),
    IntMinMagnitude,
    Float(f64),
    String(String),
    FieldTag(String),

    KwFunc,
    KwReturn,
    KwIf,
    KwElse,
    KwFor,
    KwWhile,
    KwIn,
    KwVar,
    KwConst,
    KwEnum,
    KwStruct,
    KwType,
    KwTrue,
    KwFalse,
    KwNil,
    KwGuard,
    KwBreak,
    KwContinue,
    KwDefer,
    KwSpawn,
    KwError,
    KwSwitch,
    KwCase,
    KwExport,
    KwImport,
    KwAs,

    ColonAssign,
    Arrow,
    FatArrow,
    Pipe,
    Bar,
    Ampersand,
    Caret,
    Underscore,
    Eq,
    NotEq,
    LtEq,
    GtEq,
    Lt,
    Gt,
    And,
    Or,
    Not,
    Assign,
    PlusEq,
    MinusEq,
    StarEq,
    SlashEq,
    PercentEq,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    QuestionQuestion,
    QuestionDot,
    Question,
    DotDotEq,
    DotDot,
    Dot,
    Hash,
    At,

    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Colon,
    Comma,

    Eof,
}

impl TokenKind {
    pub fn keyword_str(&self) -> Option<&'static str> {
        match self {
            TokenKind::KwFunc => Some("func"),
            TokenKind::KwReturn => Some("return"),
            TokenKind::KwIf => Some("if"),
            TokenKind::KwElse => Some("else"),
            TokenKind::KwFor => Some("for"),
            TokenKind::KwWhile => Some("while"),
            TokenKind::KwIn => Some("in"),
            TokenKind::KwVar => Some("var"),
            TokenKind::KwConst => Some("const"),
            TokenKind::KwEnum => Some("enum"),
            TokenKind::KwStruct => Some("struct"),
            TokenKind::KwType => Some("type"),
            TokenKind::KwTrue => Some("true"),
            TokenKind::KwFalse => Some("false"),
            TokenKind::KwNil => Some("nil"),
            TokenKind::KwGuard => Some("guard"),
            TokenKind::KwBreak => Some("break"),
            TokenKind::KwContinue => Some("continue"),
            TokenKind::KwDefer => Some("defer"),
            TokenKind::KwSpawn => Some("spawn"),
            TokenKind::KwError => Some("error"),
            TokenKind::KwSwitch => Some("switch"),
            TokenKind::KwCase => Some("case"),
            TokenKind::KwExport => Some("export"),
            TokenKind::KwImport => Some("import"),
            TokenKind::KwAs => Some("as"),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

impl Token {
    pub fn new(kind: TokenKind, span: Span) -> Self {
        Self { kind, span }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct LexerError {
    pub message: String,
    pub span: Span,
}

impl std::fmt::Display for LexerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}:{}] {}", self.span.line, self.span.col, self.message)
    }
}

impl std::error::Error for LexerError {}

pub struct Lexer<'a> {
    input: &'a str,
    byte_offset: usize,
    line: usize,
    col: usize,
}

impl<'a> Lexer<'a> {
    pub fn new(input: &'a str) -> Self {
        Self {
            input,
            byte_offset: 0,
            line: 1,
            col: 1,
        }
    }

    fn current_span(&self) -> Span {
        Span::new(self.line, self.col)
    }

    fn peek_char(&self) -> Option<char> {
        self.input[self.byte_offset..].chars().next()
    }

    fn peek_next_char(&self) -> Option<char> {
        let mut chars = self.input[self.byte_offset..].chars();
        chars.next()?;
        chars.next()
    }

    fn bump_char(&mut self) -> Option<char> {
        let ch = self.peek_char()?;
        self.byte_offset += ch.len_utf8();

        if ch == '\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }

        Some(ch)
    }

    fn skip_whitespace_and_comments(&mut self) {
        loop {
            match self.peek_char() {
                Some(ch) if ch.is_whitespace() => {
                    self.bump_char();
                }
                Some('/') if self.peek_next_char() == Some('/') => {
                    self.bump_char();
                    self.bump_char();
                    while let Some(c) = self.peek_char() {
                        if c == '\n' {
                            self.bump_char();
                            break;
                        }
                        self.bump_char();
                    }
                }
                _ => break,
            }
        }
    }

    fn read_number(&mut self, start_span: Span) -> Result<Token, LexerError> {
        let start_offset = self.byte_offset;
        while let Some(ch) = self.peek_char() {
            if ch.is_ascii_digit() {
                self.bump_char();
            } else {
                break;
            }
        }

        if self.peek_char() == Some('.')
            && self.peek_next_char().is_some_and(|c| c.is_ascii_digit())
        {
            self.bump_char();
            while let Some(ch) = self.peek_char() {
                if ch.is_ascii_digit() {
                    self.bump_char();
                } else {
                    break;
                }
            }
            let num_str = &self.input[start_offset..self.byte_offset];
            return match num_str.parse::<f64>() {
                Ok(value) if value.is_finite() => {
                    Ok(Token::new(TokenKind::Float(value), start_span))
                }
                _ => Err(LexerError {
                    message: format!("Invalid float literal: '{}'", num_str),
                    span: start_span,
                }),
            };
        }

        let num_str = &self.input[start_offset..self.byte_offset];
        match num_str.parse::<i64>() {
            Ok(value) => Ok(Token::new(TokenKind::Int(value), start_span)),
            Err(_) if num_str == "9223372036854775808" => {
                Ok(Token::new(TokenKind::IntMinMagnitude, start_span))
            }
            Err(_) => Err(LexerError {
                message: format!("Number too large: '{}'", num_str),
                span: start_span,
            }),
        }
    }

    fn read_string(&mut self, start_span: Span) -> Result<Token, LexerError> {
        self.bump_char();
        let mut content = String::new();

        loop {
            match self.peek_char() {
                None => {
                    return Err(LexerError {
                        message: "Unterminated string literal".to_string(),
                        span: start_span,
                    });
                }
                Some('"') => {
                    self.bump_char();
                    break;
                }
                Some('\\') => {
                    self.bump_char();
                    match self.bump_char() {
                        Some('n') => content.push('\n'),
                        Some('t') => content.push('\t'),
                        Some('r') => content.push('\r'),
                        Some('"') => content.push('"'),
                        Some('\\') => content.push('\\'),
                        Some('{') => content.push(ESCAPED_OPEN_BRACE),
                        Some('}') => content.push(ESCAPED_CLOSE_BRACE),
                        Some(other) => {
                            content.push('\\');
                            content.push(other);
                        }
                        None => {
                            return Err(LexerError {
                                message: "Unterminated escape sequence".to_string(),
                                span: self.current_span(),
                            });
                        }
                    }
                }
                Some(ch) => {
                    content.push(ch);
                    self.bump_char();
                }
            }
        }

        Ok(Token::new(TokenKind::String(content), start_span))
    }

    fn read_field_tag(&mut self, start_span: Span) -> Result<Token, LexerError> {
        self.bump_char();
        let mut content = String::new();

        loop {
            match self.peek_char() {
                None => {
                    return Err(LexerError {
                        message: "Unterminated field tag".to_string(),
                        span: start_span,
                    });
                }
                Some('`') => {
                    self.bump_char();
                    break;
                }
                Some(ch) => {
                    content.push(ch);
                    self.bump_char();
                }
            }
        }

        Ok(Token::new(TokenKind::FieldTag(content), start_span))
    }

    fn read_identifier_or_keyword(&mut self, start_span: Span) -> Token {
        let start_offset = self.byte_offset;
        while let Some(ch) = self.peek_char() {
            if ch.is_alphanumeric() || ch == '_' {
                self.bump_char();
            } else {
                break;
            }
        }

        let word = &self.input[start_offset..self.byte_offset];
        let kind = match word {
            "func" => TokenKind::KwFunc,
            "return" => TokenKind::KwReturn,
            "if" => TokenKind::KwIf,
            "else" => TokenKind::KwElse,
            "for" => TokenKind::KwFor,
            "while" => TokenKind::KwWhile,
            "in" => TokenKind::KwIn,
            "var" => TokenKind::KwVar,
            "const" => TokenKind::KwConst,
            "enum" => TokenKind::KwEnum,
            "struct" => TokenKind::KwStruct,
            "type" => TokenKind::KwType,
            "true" => TokenKind::KwTrue,
            "false" => TokenKind::KwFalse,
            "nil" => TokenKind::KwNil,
            "guard" => TokenKind::KwGuard,
            "break" => TokenKind::KwBreak,
            "continue" => TokenKind::KwContinue,
            "defer" => TokenKind::KwDefer,
            "spawn" => TokenKind::KwSpawn,
            "error" => TokenKind::KwError,
            "switch" => TokenKind::KwSwitch,
            "case" => TokenKind::KwCase,
            "export" => TokenKind::KwExport,
            "import" => TokenKind::KwImport,
            "as" => TokenKind::KwAs,
            "_" => TokenKind::Underscore,
            _ => TokenKind::Ident(word.to_string()),
        };

        Token::new(kind, start_span)
    }

    pub fn next_token(&mut self) -> Result<Token, LexerError> {
        self.skip_whitespace_and_comments();

        let start_span = self.current_span();
        let ch = match self.peek_char() {
            Some(c) => c,
            None => return Ok(Token::new(TokenKind::Eof, start_span)),
        };

        if ch.is_alphabetic() || ch == '_' {
            return Ok(self.read_identifier_or_keyword(start_span));
        }

        if ch.is_ascii_digit() {
            return self.read_number(start_span);
        }

        if ch == '"' {
            return self.read_string(start_span);
        }

        if ch == '`' {
            return self.read_field_tag(start_span);
        }

        self.bump_char();
        let kind = match ch {
            '(' => TokenKind::LParen,
            ')' => TokenKind::RParen,
            '{' => TokenKind::LBrace,
            '}' => TokenKind::RBrace,
            '[' => TokenKind::LBracket,
            ']' => TokenKind::RBracket,
            '#' => TokenKind::Hash,
            '@' => TokenKind::At,
            ',' => TokenKind::Comma,
            '?' => {
                if self.peek_char() == Some('?') {
                    self.bump_char();
                    TokenKind::QuestionQuestion
                } else if self.peek_char() == Some('.') {
                    self.bump_char();
                    TokenKind::QuestionDot
                } else {
                    TokenKind::Question
                }
            }
            '+' => {
                if self.peek_char() == Some('=') {
                    self.bump_char();
                    TokenKind::PlusEq
                } else {
                    TokenKind::Plus
                }
            }
            '*' => {
                if self.peek_char() == Some('=') {
                    self.bump_char();
                    TokenKind::StarEq
                } else {
                    TokenKind::Star
                }
            }
            '/' => {
                if self.peek_char() == Some('=') {
                    self.bump_char();
                    TokenKind::SlashEq
                } else {
                    TokenKind::Slash
                }
            }
            '%' => {
                if self.peek_char() == Some('=') {
                    self.bump_char();
                    TokenKind::PercentEq
                } else {
                    TokenKind::Percent
                }
            }
            '.' => {
                if self.peek_char() == Some('.') {
                    self.bump_char();
                    if self.peek_char() == Some('=') {
                        self.bump_char();
                        TokenKind::DotDotEq
                    } else {
                        TokenKind::DotDot
                    }
                } else {
                    TokenKind::Dot
                }
            }
            ':' => {
                if self.peek_char() == Some('=') {
                    self.bump_char();
                    TokenKind::ColonAssign
                } else {
                    TokenKind::Colon
                }
            }
            '-' => {
                if self.peek_char() == Some('>') {
                    self.bump_char();
                    TokenKind::Arrow
                } else if self.peek_char() == Some('=') {
                    self.bump_char();
                    TokenKind::MinusEq
                } else {
                    TokenKind::Minus
                }
            }
            '=' => {
                if self.peek_char() == Some('=') {
                    self.bump_char();
                    TokenKind::Eq
                } else if self.peek_char() == Some('>') {
                    self.bump_char();
                    TokenKind::FatArrow
                } else {
                    TokenKind::Assign
                }
            }
            '!' => {
                if self.peek_char() == Some('=') {
                    self.bump_char();
                    TokenKind::NotEq
                } else {
                    TokenKind::Not
                }
            }
            '<' => {
                if self.peek_char() == Some('=') {
                    self.bump_char();
                    TokenKind::LtEq
                } else {
                    TokenKind::Lt
                }
            }
            '>' => {
                if self.peek_char() == Some('=') {
                    self.bump_char();
                    TokenKind::GtEq
                } else {
                    TokenKind::Gt
                }
            }
            '&' => {
                if self.peek_char() == Some('&') {
                    self.bump_char();
                    TokenKind::And
                } else {
                    TokenKind::Ampersand
                }
            }
            '^' => TokenKind::Caret,
            '|' => {
                if self.peek_char() == Some('|') {
                    self.bump_char();
                    TokenKind::Or
                } else if self.peek_char() == Some('>') {
                    self.bump_char();
                    TokenKind::Pipe
                } else {
                    TokenKind::Bar
                }
            }
            other => {
                return Err(LexerError {
                    message: format!("Unexpected character: '{}'", other),
                    span: start_span,
                });
            }
        };

        Ok(Token::new(kind, start_span))
    }

    pub fn tokenize_all(&mut self) -> Result<Vec<Token>, LexerError> {
        let mut tokens = Vec::new();
        loop {
            let tok = self.next_token()?;
            let is_eof = tok.kind == TokenKind::Eof;
            tokens.push(tok);
            if is_eof {
                break;
            }
        }
        Ok(tokens)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lex_guard_and_coalesce() {
        let mut lexer = Lexer::new("guard x > 0 else { return a ?? 10 }");
        let tokens = lexer.tokenize_all().unwrap();
        assert_eq!(tokens[0].kind, TokenKind::KwGuard);
        assert_eq!(tokens[1].kind, TokenKind::Ident("x".to_string()));
        assert_eq!(tokens[2].kind, TokenKind::Gt);
        assert_eq!(tokens[3].kind, TokenKind::Int(0));
        assert_eq!(tokens[4].kind, TokenKind::KwElse);
        assert_eq!(tokens[5].kind, TokenKind::LBrace);
        assert_eq!(tokens[6].kind, TokenKind::KwReturn);
        assert_eq!(tokens[7].kind, TokenKind::Ident("a".to_string()));
        assert_eq!(tokens[8].kind, TokenKind::QuestionQuestion);
        assert_eq!(tokens[9].kind, TokenKind::Int(10));
        assert_eq!(tokens[10].kind, TokenKind::RBrace);
    }

    #[test]
    fn test_lex_break_continue_pipe() {
        let mut lexer = Lexer::new("for x in list { if x == 1 { continue } break } data |> process()");
        let tokens = lexer.tokenize_all().unwrap();
        assert!(tokens.iter().any(|t| t.kind == TokenKind::KwContinue));
        assert!(tokens.iter().any(|t| t.kind == TokenKind::KwBreak));
        assert!(tokens.iter().any(|t| t.kind == TokenKind::Pipe));
    }

    #[test]
    fn test_lex_error_switch_tuples_bar() {
        let code = "error NotFound { id: Int } switch res { case (val, _): return val } A | B";
        let mut lexer = Lexer::new(code);
        let tokens = lexer.tokenize_all().unwrap();
        assert_eq!(tokens[0].kind, TokenKind::KwError);
        assert!(tokens.iter().any(|t| t.kind == TokenKind::KwSwitch));
        assert!(tokens.iter().any(|t| t.kind == TokenKind::KwCase));
        assert!(tokens.iter().any(|t| t.kind == TokenKind::Underscore));
        assert!(tokens.iter().any(|t| t.kind == TokenKind::Bar));
    }

    #[test]
    fn test_lex_export_import_as() {
        let mut lexer = Lexer::new("export func foo() {}\nimport cdt.time as clock\nimport \"./users\" as users");
        let tokens = lexer.tokenize_all().unwrap();
        assert_eq!(tokens[0].kind, TokenKind::KwExport);
        assert_eq!(tokens[1].kind, TokenKind::KwFunc);
        assert!(tokens.iter().any(|t| t.kind == TokenKind::KwImport));
        assert!(tokens.iter().any(|t| t.kind == TokenKind::KwAs));
    }
}
