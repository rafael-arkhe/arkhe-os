//! Compilador determinístico `LAB-06` (`P3`): lexer, AST, parser recursivo
//! descendente, gerador de bytecode (`BytecodeProgram`) e manifesto.

use serde::{Deserialize, Serialize};

/// Instrução determinística de bytecode emitida por `LAB-06` e executada por `LAB-03`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", content = "arg", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VmOp {
    Push(i64),
    Load(usize),
    Store(usize),
    Add,
    Sub,
    Mul,
    Div,
    Halt,
}

/// Programa de bytecode canônico produzido pelo compilador `LAB-06`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BytecodeProgram {
    pub symbols: Vec<String>,
    pub instructions: Vec<VmOp>,
}

/// Compilador real determinístico (`LAB-06`, `P3`).
#[derive(Debug, Default)]
pub struct Lab06ExprCompiler;
