pub mod simd;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind<'a> {
    Identifier(&'a str),
    Instruction(&'a str),
    Prefix(&'a str),
    Register(&'a str),
    Directive(&'a str),
    Label(&'a str),
    Number(i64),
    Comma,
    Colon,
    OpenBracket,
    CloseBracket,
    Plus,
    Minus,
    Star,
    Slash,
    StringLiteral(&'a str),
    Newline,
    Comment(&'a str),
    Eof,
}

#[derive(Debug, Clone, Copy)]
pub struct Token<'a> {
    pub kind: TokenKind<'a>,
    pub line: u32,
    pub offset: u32,
}

pub struct Lexer<'a> {
    source: &'a [u8],
    cursor: usize,
    line: u32,
}

impl<'a> Lexer<'a> {
    pub fn new(source: &'a [u8]) -> Self {
        Self {
            source,
            cursor: 0,
            line: 1,
        }
    }

    pub fn next_token(&mut self) -> Token<'a> {
        loop {
            self.skip_whitespace();

            if self.cursor >= self.source.len() {
                return Token {
                    kind: TokenKind::Eof,
                    line: self.line,
                    offset: self.cursor as u32,
                };
            }

            let start = self.cursor;
            let b = self.source[self.cursor];

            match b {
                b'\n' => {
                    self.cursor += 1;
                    let t = Token {
                        kind: TokenKind::Newline,
                        line: self.line,
                        offset: start as u32,
                    };
                    self.line += 1;
                    return t;
                }
                b'\r' => {
                    self.cursor += 1;
                    if self.cursor < self.source.len() && self.source[self.cursor] == b'\n' {
                        self.cursor += 1;
                    }
                    let t = Token {
                        kind: TokenKind::Newline,
                        line: self.line,
                        offset: start as u32,
                    };
                    self.line += 1;
                    return t;
                }
                b';' => {
                    self.cursor += 1;
                    let comment_start = self.cursor;
                    let rest = &self.source[self.cursor..];
                    let comment_len = if let Some(pos) = simd::find_newline(rest) {
                        pos
                    } else {
                        rest.len()
                    };
                    self.cursor += comment_len;
                    let comment = std::str::from_utf8(&self.source[comment_start..self.cursor]).unwrap_or("");
                    return Token {
                        kind: TokenKind::Comment(comment),
                        line: self.line,
                        offset: start as u32,
                    };
                }
                b',' => { self.cursor += 1; return Token { kind: TokenKind::Comma, line: self.line, offset: start as u32 }; }
                b':' => { self.cursor += 1; return Token { kind: TokenKind::Colon, line: self.line, offset: start as u32 }; }
                b'[' => { self.cursor += 1; return Token { kind: TokenKind::OpenBracket, line: self.line, offset: start as u32 }; }
                b']' => { self.cursor += 1; return Token { kind: TokenKind::CloseBracket, line: self.line, offset: start as u32 }; }
                b'+' => { self.cursor += 1; return Token { kind: TokenKind::Plus, line: self.line, offset: start as u32 }; }
                b'-' => { self.cursor += 1; return Token { kind: TokenKind::Minus, line: self.line, offset: start as u32 }; }
                b'*' => { self.cursor += 1; return Token { kind: TokenKind::Star, line: self.line, offset: start as u32 }; }
                b'/' => { self.cursor += 1; return Token { kind: TokenKind::Slash, line: self.line, offset: start as u32 }; }
                b'"' | b'\'' => {
                    let quote = b;
                    self.cursor += 1;
                    let str_start = self.cursor;
                    while self.cursor < self.source.len() && self.source[self.cursor] != quote && self.source[self.cursor] != b'\n' && self.source[self.cursor] != b'\r' {
                        self.cursor += 1;
                    }
                    let str_val = std::str::from_utf8(&self.source[str_start..self.cursor]).unwrap_or("");
                    if self.cursor < self.source.len() && self.source[self.cursor] == quote {
                        self.cursor += 1;
                    }
                    return Token {
                        kind: TokenKind::StringLiteral(str_val),
                        line: self.line,
                        offset: start as u32,
                    };
                }
                b'%' | b'$' | b'a'..=b'z' | b'A'..=b'Z' | b'_' | b'.' => {
                    while self.cursor < self.source.len() {
                        let c = self.source[self.cursor];
                        if c.is_ascii_alphanumeric() || c == b'_' || c == b'.' || c == b'%' || c == b'$' {
                            self.cursor += 1;
                        } else {
                            break;
                        }
                    }
                    let text = std::str::from_utf8(&self.source[start..self.cursor]).unwrap_or("");
                    let lower = text.to_ascii_lowercase();

                    // Detectar si termina en dos puntos (Label), EXCEPTO prefijos de segmento conocidos como fs:, gs:, ds:, es:, ss:, cs:
                    let is_segment_override = matches!(lower.as_str(), "fs" | "gs" | "ds" | "es" | "ss" | "cs");
                    if self.cursor < self.source.len() && self.source[self.cursor] == b':' && !is_segment_override {
                        self.cursor += 1; // consumir ':'
                        return Token {
                            kind: TokenKind::Label(text),
                            line: self.line,
                            offset: start as u32,
                        };
                    }

                    let kind = classify_ident(text);
                    return Token {
                        kind,
                        line: self.line,
                        offset: start as u32,
                    };
                }
                b'0'..=b'9' => {
                    let is_hex = b == b'0' && self.cursor + 1 < self.source.len() && (self.source[self.cursor + 1] == b'x' || self.source[self.cursor + 1] == b'X');
                    if is_hex {
                        self.cursor += 2;
                        let hex_start = self.cursor;
                        while self.cursor < self.source.len() && self.source[self.cursor].is_ascii_hexdigit() {
                            self.cursor += 1;
                        }
                        let val_str = std::str::from_utf8(&self.source[hex_start..self.cursor]).unwrap_or("0");
                        let val = u64::from_str_radix(val_str, 16).map(|v| v as i64).unwrap_or(0);
                        return Token { kind: TokenKind::Number(val), line: self.line, offset: start as u32 };
                    } else {
                        while self.cursor < self.source.len() && (self.source[self.cursor].is_ascii_hexdigit() || self.source[self.cursor] == b'h' || self.source[self.cursor] == b'H') {
                            self.cursor += 1;
                        }
                        let raw = std::str::from_utf8(&self.source[start..self.cursor]).unwrap_or("0");
                        let val = if raw.ends_with('h') || raw.ends_with('H') {
                            u64::from_str_radix(&raw[..raw.len()-1], 16).map(|v| v as i64).unwrap_or(0)
                        } else {
                            raw.parse::<i64>().unwrap_or(0)
                        };
                        return Token { kind: TokenKind::Number(val), line: self.line, offset: start as u32 };
                    }
                }
                _ => {
                    self.cursor += 1;
                    continue;
                }
            }
        }
    }

    fn skip_whitespace(&mut self) {
        while self.cursor < self.source.len() {
            let c = self.source[self.cursor];
            if c == b' ' || c == b'\t' {
                self.cursor += 1;
            } else {
                break;
            }
        }
    }
}

fn classify_ident(ident: &str) -> TokenKind<'_> {
    let lower = ident.to_ascii_lowercase();

    // Directivas que empiezan por %
    if lower.starts_with('%') {
        return TokenKind::Directive(ident);
    }

    match lower.as_str() {
        // Prefijos de instrucción en ASM x86_64
        "lock" | "rep" | "repe" | "repz" | "repne" | "repnz" => {
            TokenKind::Prefix(ident)
        }
        // Registros x64 / x86 / 16-bit / 8-bit / RIP / SIMD / Control
        "rax" | "rbx" | "rcx" | "rdx" | "rsi" | "rdi" | "rbp" | "rsp" |
        "r8" | "r9" | "r10" | "r11" | "r12" | "r13" | "r14" | "r15" |
        "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp" | "esp" |
        "r8d" | "r9d" | "r10d" | "r11d" | "r12d" | "r13d" | "r14d" | "r15d" |
        "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" | "sp" |
        "r8w" | "r9w" | "r10w" | "r11w" | "r12w" | "r13w" | "r14w" | "r15w" |
        "al" | "ah" | "bl" | "bh" | "cl" | "ch" | "dl" | "dh" |
        "sil" | "dil" | "bpl" | "spl" |
        "r8b" | "r9b" | "r10b" | "r11b" | "r12b" | "r13b" | "r14b" | "r15b" |
        "rip" | "eip" |
        "cr0" | "cr2" | "cr3" | "cr4" | "dr0" | "dr1" | "dr2" | "dr3" | "dr6" | "dr7" |
        "cs" | "ds" | "es" | "fs" | "gs" | "ss" |
        "xmm0" | "xmm1" | "xmm2" | "xmm3" | "xmm4" | "xmm5" | "xmm6" | "xmm7" |
        "xmm8" | "xmm9" | "xmm10" | "xmm11" | "xmm12" | "xmm13" | "xmm14" | "xmm15" |
        "xmm16" | "xmm17" | "xmm18" | "xmm19" | "xmm20" | "xmm21" | "xmm22" | "xmm23" |
        "xmm24" | "xmm25" | "xmm26" | "xmm27" | "xmm28" | "xmm29" | "xmm30" | "xmm31" |
        "ymm0" | "ymm1" | "ymm2" | "ymm3" | "ymm4" | "ymm5" | "ymm6" | "ymm7" |
        "ymm8" | "ymm9" | "ymm10" | "ymm11" | "ymm12" | "ymm13" | "ymm14" | "ymm15" |
        "ymm16" | "ymm17" | "ymm18" | "ymm19" | "ymm20" | "ymm21" | "ymm22" | "ymm23" |
        "ymm24" | "ymm25" | "ymm26" | "ymm27" | "ymm28" | "ymm29" | "ymm30" | "ymm31" |
        "zmm0" | "zmm1" | "zmm2" | "zmm3" | "zmm4" | "zmm5" | "zmm6" | "zmm7" |
        "zmm8" | "zmm9" | "zmm10" | "zmm11" | "zmm12" | "zmm13" | "zmm14" | "zmm15" |
        "zmm16" | "zmm17" | "zmm18" | "zmm19" | "zmm20" | "zmm21" | "zmm22" | "zmm23" |
        "zmm24" | "zmm25" | "zmm26" | "zmm27" | "zmm28" | "zmm29" | "zmm30" | "zmm31" => {
            TokenKind::Register(ident)
        }
        // Directivas (NASM / MASM / FASM / GAS)
        "default" | "rel" | "bits" | "section" | "segment" | "global" | "extern" | "proc" | "endp" |
        "align" | ".align" | ".p2align" | ".balign" | "db" | "dw" | "dd" | "dq" | "resb" | "resw" | "resd" | "resq" | "equ" | "times" | "include" | "public" => {
            TokenKind::Directive(ident)
        }
        // Instrucciones x64 / SIMD / Control / Strings / Arith
        "mov" | "lea" | "call" | "ret" | "push" | "pop" | "sub" | "add" | "xor" | "test" | "cmp" |
        "jmp" | "je" | "jne" | "jz" | "jnz" | "jg" | "jge" | "jl" | "jle" | "ja" | "jae" | "jb" | "jbe" |
        "js" | "jns" | "jo" | "jno" | "jp" | "jnp" | "jrcxz" | "jecxz" |
        "cmovz" | "cmovnz" | "cmove" | "cmovne" | "cmovg" | "cmovge" | "cmovl" | "cmovle" | "cmova" | "cmovae" | "cmovb" | "cmovbe" |
        "setz" | "setnz" | "sete" | "setne" | "setg" | "setge" | "setl" | "setle" | "seta" | "setae" | "setb" | "setbe" |
        "nop" | "syscall" | "sysret" | "int" | "ud2" | "cpuid" | "rdtsc" | "lfence" | "sfence" | "mfence" |
        "loop" | "loope" | "loopne" |
        "imul" | "mul" | "idiv" | "div" | "inc" | "dec" | "shl" | "shr" | "sar" | "sal" | "rol" | "ror" | "rcl" | "rcr" |
        "neg" | "not" | "and" | "or" | "bswap" | "xchg" | "xadd" | "cmpxchg" | "cmpxchg8b" | "cmpxchg16b" |
        "cdqe" | "cqo" | "cbw" | "cwd" | "cdq" | "movsx" | "movsxd" | "movzx" |
        "enter" | "leave" | "pause" | "cld" | "std" |
        "pushf" | "pushfq" | "popf" | "popfq" | "pusha" | "popa" | "salc" | "aad" | "aam" |
        "cmpsb" | "cmpsw" | "cmpsd" | "cmpsq" | "scasb" | "scasw" | "scasd" | "scasq" |
        "movsb" | "movsw" | "movsd" | "movsq" | "stosb" | "stosw" | "stosd" | "stosq" | "lodsb" | "lodsw" | "lodsd" | "lodsq" |
        "movss" | "movaps" | "movups" | "movapd" | "movupd" | "movdqa" | "movdqu" | "cvtsi2ss" | "cvtsi2sd" |
        "ucomiss" | "ucomisd" | "comiss" | "comisd" | "vucomiss" | "vucomisd" | "vcomiss" | "vcomisd" |
        "vmovups" | "vmovaps" | "vmovntdq" | "vzeroupper" | "vxorps" | "vmovdqu" | "vmovdqa" => {
            TokenKind::Instruction(ident)
        }
        _ => TokenKind::Identifier(ident),
    }
}
