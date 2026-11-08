#[derive(Debug, Clone)]
pub enum Operand<'a> {
    Reg(&'a str),
    Imm(i64),
    Mem(String),
    LabelRef(&'a str),
    StringLiteral(&'a str),
}

#[derive(Debug, Clone)]
pub struct Instruction<'a> {
    pub prefix: Option<&'a str>,
    pub mnemonic: &'a str,
    pub operands: Vec<Operand<'a>>,
    pub line: u32,
    pub offset: u32,
}

#[derive(Debug, Clone)]
pub enum ParsedLine<'a> {
    Instruction(Instruction<'a>),
    Label { name: &'a str, line: u32, offset: u32 },
    Directive { name: &'a str, args: Vec<&'a str>, line: u32, offset: u32 },
    Comment { text: &'a str, line: u32, offset: u32 },
}
