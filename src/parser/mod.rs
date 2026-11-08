pub mod instruction;

use crate::lexer::{Lexer, Token, TokenKind};
pub use instruction::{Instruction, Operand, ParsedLine};

pub struct Parser<'a> {
    lexer: Lexer<'a>,
    current_token: Token<'a>,
}

impl<'a> Parser<'a> {
    pub fn new(source: &'a [u8]) -> Self {
        let mut lexer = Lexer::new(source);
        let current_token = lexer.next_token();
        Self {
            lexer,
            current_token,
        }
    }

    pub fn parse_all(&mut self) -> Vec<ParsedLine<'a>> {
        let mut lines = Vec::with_capacity(256);
        while self.current_token.kind != TokenKind::Eof {
            if let Some(line) = self.parse_line() {
                lines.push(line);
            }
        }
        lines
    }

    fn advance(&mut self) -> Token<'a> {
        let prev = self.current_token;
        self.current_token = self.lexer.next_token();
        prev
    }

    fn parse_line(&mut self) -> Option<ParsedLine<'a>> {
        // Ignorar líneas vacías y saltos
        while self.current_token.kind == TokenKind::Newline {
            self.advance();
        }

        if self.current_token.kind == TokenKind::Eof {
            return None;
        }

        let line_num = self.current_token.line;
        let offset = self.current_token.offset;

        match self.current_token.kind {
            TokenKind::Label(name) => {
                self.advance();
                Some(ParsedLine::Label { name, line: line_num, offset })
            }
            TokenKind::Directive(name) => {
                self.advance();
                let mut args = Vec::new();
                while self.current_token.kind != TokenKind::Newline && self.current_token.kind != TokenKind::Eof {
                    match self.current_token.kind {
                        TokenKind::Identifier(arg) | TokenKind::Directive(arg) | TokenKind::Register(arg) | TokenKind::StringLiteral(arg) => {
                            args.push(arg);
                            self.advance();
                        }
                        TokenKind::Number(n) => {
                            // Preservar el valor numérico en args convirtiéndolo a representación literal de string
                            // mediante Box::leak / string formateado en el vector para que directivas como 'align 16'
                            // no pierdan su operando de silicio
                            let num_str = Box::leak(n.to_string().into_boxed_str());
                            args.push(&*num_str);
                            self.advance();
                        }
                        TokenKind::Comment(_) => break,
                        _ => {
                            self.advance();
                        }
                    }
                }
                self.skip_to_eol();
                Some(ParsedLine::Directive { name, args, line: line_num, offset })
            }
            TokenKind::Prefix(prefix) => {
                self.advance();
                // Si tras el prefijo viene una instrucción (ej: lock inc [rax] o rep stosq)
                if let TokenKind::Instruction(mnemonic) = self.current_token.kind {
                    self.advance();
                    let operands = self.parse_operands();
                    Some(ParsedLine::Instruction(Instruction {
                        prefix: Some(prefix),
                        mnemonic,
                        operands,
                        line: line_num,
                        offset,
                    }))
                } else {
                    // Prefijo huérfano (ej: lock suelto)
                    let operands = self.parse_operands();
                    Some(ParsedLine::Instruction(Instruction {
                        prefix: None,
                        mnemonic: prefix,
                        operands,
                        line: line_num,
                        offset,
                    }))
                }
            }
            TokenKind::Instruction(mnemonic) => {
                self.advance();
                let operands = self.parse_operands();
                Some(ParsedLine::Instruction(Instruction {
                    prefix: None,
                    mnemonic,
                    operands,
                    line: line_num,
                    offset,
                }))
            }
            TokenKind::Comment(text) => {
                self.advance();
                Some(ParsedLine::Comment { text, line: line_num, offset })
            }
            _ => {
                self.advance();
                None
            }
        }
    }

    fn parse_operands(&mut self) -> Vec<Operand<'a>> {
        let mut ops = Vec::with_capacity(3);
        let mut pending_size_prefix: Option<String> = None;

        while self.current_token.kind != TokenKind::Newline && self.current_token.kind != TokenKind::Eof {
            match self.current_token.kind {
                TokenKind::Register(r) => {
                    // Chequear si es un prefijo de segmento seguido de dos puntos: fs:[rax]
                    let reg_name = r;
                    self.advance();
                    if self.current_token.kind == TokenKind::Colon {
                        self.advance();
                        if let Some(prefix) = &mut pending_size_prefix {
                            prefix.push(' ');
                            prefix.push_str(reg_name);
                            prefix.push(':');
                        } else {
                            pending_size_prefix = Some(format!("{}:", reg_name));
                        }
                    } else {
                        ops.push(Operand::Reg(reg_name));
                    }
                }
                TokenKind::Number(n) => {
                    ops.push(Operand::Imm(n));
                    self.advance();
                }
                TokenKind::Minus => {
                    self.advance();
                    if let TokenKind::Number(n) = self.current_token.kind {
                        ops.push(Operand::Imm(-n));
                        self.advance();
                    } else if let TokenKind::Identifier(id) = self.current_token.kind {
                        ops.push(Operand::LabelRef(id));
                        self.advance();
                    }
                }
                TokenKind::StringLiteral(s) => {
                    ops.push(Operand::StringLiteral(s));
                    self.advance();
                }
                TokenKind::Identifier(id) => {
                    let id_lower = id.to_ascii_lowercase();
                    if matches!(id_lower.as_str(), "byte" | "word" | "dword" | "qword" | "tword" | "oword" | "yword" | "zword" | "ptr") {
                        if let Some(prefix) = &mut pending_size_prefix {
                            prefix.push(' ');
                            prefix.push_str(id);
                        } else {
                            pending_size_prefix = Some(id.to_string());
                        }
                        self.advance();
                    } else {
                        self.advance();
                        if self.current_token.kind == TokenKind::Colon && matches!(id_lower.as_str(), "fs" | "gs" | "ds" | "es" | "cs" | "ss") {
                            self.advance();
                            if let Some(prefix) = &mut pending_size_prefix {
                                prefix.push(' ');
                                prefix.push_str(id);
                                prefix.push(':');
                            } else {
                                pending_size_prefix = Some(format!("{}:", id));
                            }
                        } else {
                            ops.push(Operand::LabelRef(id));
                        }
                    }
                }
                TokenKind::OpenBracket => {
                    self.advance();
                    let mut mem_str = if let Some(prefix) = pending_size_prefix.take() {
                        format!("{} [", prefix)
                    } else {
                        "[".to_string()
                    };
                    while self.current_token.kind != TokenKind::CloseBracket && self.current_token.kind != TokenKind::Newline && self.current_token.kind != TokenKind::Eof {
                        match self.current_token.kind {
                            TokenKind::Register(r) => {
                                if !mem_str.ends_with('[') && !mem_str.ends_with('+') && !mem_str.ends_with('-') && !mem_str.ends_with('*') && !mem_str.ends_with('/') {
                                    mem_str.push(' ');
                                }
                                mem_str.push_str(r);
                            }
                            TokenKind::Identifier(i) | TokenKind::Directive(i) => {
                                if !mem_str.ends_with('[') && !mem_str.ends_with('+') && !mem_str.ends_with('-') && !mem_str.ends_with('*') && !mem_str.ends_with('/') {
                                    mem_str.push(' ');
                                }
                                mem_str.push_str(i);
                            }
                            TokenKind::Number(n) => {
                                mem_str.push_str(&n.to_string());
                            }
                            TokenKind::Plus => mem_str.push('+'),
                            TokenKind::Minus => mem_str.push('-'),
                            TokenKind::Star => mem_str.push('*'),
                            TokenKind::Slash => mem_str.push('/'),
                            _ => {}
                        }
                        self.advance();
                    }
                    if self.current_token.kind == TokenKind::CloseBracket {
                        self.advance();
                    }
                    mem_str.push(']');
                    ops.push(Operand::Mem(mem_str));
                }
                TokenKind::Comma => {
                    self.advance();
                }
                TokenKind::Comment(_) => {
                    self.advance();
                    break;
                }
                _ => {
                    self.advance();
                }
            }
        }
        ops
    }

    fn skip_to_eol(&mut self) {
        while self.current_token.kind != TokenKind::Newline && self.current_token.kind != TokenKind::Eof {
            self.advance();
        }
        if self.current_token.kind == TokenKind::Newline {
            self.advance();
        }
    }
}
