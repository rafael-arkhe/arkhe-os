//! 3 classes heterogêneas de laboratório com componentes reais executáveis (`F4`):
//!
//! 1. **Compiler (`LAB-06`, `P3`)**: lexer + parser recursivo descendente + gerador
//!    determinístico de bytecode (`BytecodeProgram`), produzindo artefato `AC`.
//! 2. **VM / CPU Emulator (`LAB-03`, `P5`)**: VM de pilha determinística com orçamento
//!    explícito de passos e memória que consome o bytecode via porta `PC` tipada.
//! 3. **File System / Database (`LAB-12`, `P4`)**: banco KV/WAL determinístico com
//!    cadeia de hashes `SHA-256` que persiste e consulta resultados do pipeline
//!    `LAB-06 -> LAB-03` via porta `PC` tipada.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::canonical::{
    canonical_struct_digest, canonicalize_struct, parse_closed_json, sha256_digest,
};
use crate::contracts::{
    ArtifactContract, BootMountMode, CanonicalizationMode, DependencyKind, DevMountMode,
    EpistemicClaim, EtcMountMode, ExecutionContract, FhsAccessOp, FhsAccessRequest, FhsMountPolicy,
    HomeMountMode, LabDependency, LabManifest, OptMountMode, Plane, PortContract, PortDirection,
    RootMountMode, RuntimeCycleSpec, TmpMountMode, TransportBinding, TrustZone,
    UniversalComponentContract, UsfError, VarMountMode, SCHEMA_LAB_MANIFEST_V1, SCHEMA_PC_V1,
    SCHEMA_UCC_V1,
};
use crate::governance::{ExecutionBroker, PolicyDecision, PolicyEngine, SettingsIntent};
use crate::store::ArtifactStore;

pub const PORT_TYPE_BYTECODE_V1: &str = "usf.bytecode.v1";
pub const PORT_TYPE_VM_RESULT_V1: &str = "usf.vm_result.v1";
pub const PORT_TYPE_KV_SNAPSHOT_V1: &str = "usf.kv_snapshot.v1";

pub fn bytecode_schema_ref() -> String {
    sha256_digest(b"usf.schema.bytecode.v1")
}

pub fn vm_result_schema_ref() -> String {
    sha256_digest(b"usf.schema.vm_result.v1")
}

pub fn kv_snapshot_schema_ref() -> String {
    sha256_digest(b"usf.schema.kv_snapshot.v1")
}

// ============================================================================
// 1. LAB-06 (P3) — Compilador Determinístico Real (Lexer + Parser + Bytecode)
// ============================================================================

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

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Let,
    Return,
    Ident(String),
    Int(i64),
    Plus,
    Minus,
    Star,
    Slash,
    Eq,
    LParen,
    RParen,
    Semi,
}

#[derive(Debug, Clone)]
enum Expr {
    Int(i64),
    Var(String),
    Neg(Box<Expr>),
    Bin {
        op: BinOp,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
    },
}

#[derive(Debug, Clone, Copy)]
enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
}

#[derive(Debug, Clone)]
enum Stmt {
    Let(String, Expr),
    Return(Expr),
}

fn lex(source: &str) -> Result<Vec<Token>, UsfError> {
    let mut tokens = Vec::new();
    let bytes = source.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match b {
            b'+' => {
                tokens.push(Token::Plus);
                i += 1;
            }
            b'-' => {
                tokens.push(Token::Minus);
                i += 1;
            }
            b'*' => {
                tokens.push(Token::Star);
                i += 1;
            }
            b'/' => {
                tokens.push(Token::Slash);
                i += 1;
            }
            b'=' => {
                tokens.push(Token::Eq);
                i += 1;
            }
            b'(' => {
                tokens.push(Token::LParen);
                i += 1;
            }
            b')' => {
                tokens.push(Token::RParen);
                i += 1;
            }
            b';' => {
                tokens.push(Token::Semi);
                i += 1;
            }
            b'0'..=b'9' => {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let raw = &source[start..i];
                let val = raw.parse::<i64>().map_err(|_| UsfError::ExecutionFailed {
                    detail: format!("literal inteiro fora de faixa: '{raw}'"),
                })?;
                tokens.push(Token::Int(val));
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = &source[start..i];
                match ident {
                    "let" => tokens.push(Token::Let),
                    "return" => tokens.push(Token::Return),
                    _ => tokens.push(Token::Ident(ident.to_string())),
                }
            }
            other => {
                return Err(UsfError::ExecutionFailed {
                    detail: format!("caractere inválido '{}' na posição {i}", other as char),
                });
            }
        }
    }

    Ok(tokens)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn new(tokens: Vec<Token>) -> Self {
        Self { tokens, pos: 0 }
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Token> {
        if self.pos < self.tokens.len() {
            let tok = self.tokens[self.pos].clone();
            self.pos += 1;
            Some(tok)
        } else {
            None
        }
    }

    fn parse_program(&mut self) -> Result<Vec<Stmt>, UsfError> {
        let mut stmts = Vec::new();
        while self.peek().is_some() {
            let stmt = match self.peek() {
                Some(Token::Let) => {
                    self.next();
                    let name = match self.next() {
                        Some(Token::Ident(n)) => n,
                        _ => {
                            return Err(UsfError::ExecutionFailed {
                                detail: "esperado identificador após 'let'".to_string(),
                            });
                        }
                    };
                    if self.next() != Some(Token::Eq) {
                        return Err(UsfError::ExecutionFailed {
                            detail: "esperado '=' na declaração 'let'".to_string(),
                        });
                    }
                    let expr = self.parse_expr()?;
                    if self.next() != Some(Token::Semi) {
                        return Err(UsfError::ExecutionFailed {
                            detail: "esperado ';' após declaração 'let'".to_string(),
                        });
                    }
                    Stmt::Let(name, expr)
                }
                Some(Token::Return) => {
                    self.next();
                    let expr = self.parse_expr()?;
                    if self.peek() == Some(&Token::Semi) {
                        self.next();
                    }
                    Stmt::Return(expr)
                }
                _ => {
                    let expr = self.parse_expr()?;
                    if self.peek() == Some(&Token::Semi) {
                        self.next();
                    }
                    Stmt::Return(expr)
                }
            };
            stmts.push(stmt);
        }
        if stmts.is_empty() {
            return Err(UsfError::ExecutionFailed {
                detail: "programa fonte vazio".to_string(),
            });
        }
        Ok(stmts)
    }

    fn parse_expr(&mut self) -> Result<Expr, UsfError> {
        let mut lhs = self.parse_term()?;
        while let Some(tok) = self.peek() {
            let op = match tok {
                Token::Plus => BinOp::Add,
                Token::Minus => BinOp::Sub,
                _ => break,
            };
            self.next();
            let rhs = self.parse_term()?;
            lhs = Expr::Bin {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_term(&mut self) -> Result<Expr, UsfError> {
        let mut lhs = self.parse_factor()?;
        while let Some(tok) = self.peek() {
            let op = match tok {
                Token::Star => BinOp::Mul,
                Token::Slash => BinOp::Div,
                _ => break,
            };
            self.next();
            let rhs = self.parse_factor()?;
            lhs = Expr::Bin {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_factor(&mut self) -> Result<Expr, UsfError> {
        match self.next() {
            Some(Token::Minus) => Ok(Expr::Neg(Box::new(self.parse_factor()?))),
            Some(Token::Int(v)) => Ok(Expr::Int(v)),
            Some(Token::Ident(name)) => Ok(Expr::Var(name)),
            Some(Token::LParen) => {
                let expr = self.parse_expr()?;
                if self.next() != Some(Token::RParen) {
                    return Err(UsfError::ExecutionFailed {
                        detail: "parêntese ')' ausente".to_string(),
                    });
                }
                Ok(expr)
            }
            other => Err(UsfError::ExecutionFailed {
                detail: format!("token inesperado em expressão: {other:?}"),
            }),
        }
    }
}

fn emit_expr(
    expr: &Expr,
    symbols: &BTreeMap<String, usize>,
    instructions: &mut Vec<VmOp>,
) -> Result<(), UsfError> {
    match expr {
        Expr::Int(v) => instructions.push(VmOp::Push(*v)),
        Expr::Var(name) => {
            let Some(&slot) = symbols.get(name) else {
                return Err(UsfError::ExecutionFailed {
                    detail: format!("variável não declarada '{name}'"),
                });
            };
            instructions.push(VmOp::Load(slot));
        }
        Expr::Neg(inner) => {
            instructions.push(VmOp::Push(0));
            emit_expr(inner, symbols, instructions)?;
            instructions.push(VmOp::Sub);
        }
        Expr::Bin { op, lhs, rhs } => {
            emit_expr(lhs, symbols, instructions)?;
            emit_expr(rhs, symbols, instructions)?;
            instructions.push(match op {
                BinOp::Add => VmOp::Add,
                BinOp::Sub => VmOp::Sub,
                BinOp::Mul => VmOp::Mul,
                BinOp::Div => VmOp::Div,
            });
        }
    }
    Ok(())
}

/// Compilador real determinístico (`LAB-06`, `P3`).
#[derive(Debug, Default)]
pub struct Lab06ExprCompiler;

impl Lab06ExprCompiler {
    pub const COMPONENT_ID: &'static str = "usf.lab06.expr-compiler";
    pub const LAB_ID: &'static str = "LAB-06";

    /// Compila código fonte para `BytecodeProgram` determinístico.
    pub fn compile(source: &str) -> Result<BytecodeProgram, UsfError> {
        let tokens = lex(source)?;
        let mut parser = Parser::new(tokens);
        let stmts = parser.parse_program()?;

        let mut symbol_slots: BTreeMap<String, usize> = BTreeMap::new();
        let mut symbols: Vec<String> = Vec::new();
        let mut instructions = Vec::new();
        let mut has_return = false;

        for stmt in stmts {
            match stmt {
                Stmt::Let(name, expr) => {
                    emit_expr(&expr, &symbol_slots, &mut instructions)?;
                    let slot = if let Some(&existing) = symbol_slots.get(&name) {
                        existing
                    } else {
                        let next_slot = symbols.len();
                        symbols.push(name.clone());
                        symbol_slots.insert(name, next_slot);
                        next_slot
                    };
                    instructions.push(VmOp::Store(slot));
                }
                Stmt::Return(expr) => {
                    emit_expr(&expr, &symbol_slots, &mut instructions)?;
                    instructions.push(VmOp::Halt);
                    has_return = true;
                    break;
                }
            }
        }

        if !has_return {
            return Err(UsfError::ExecutionFailed {
                detail: "programa não contém expressão ou instrução 'return'".to_string(),
            });
        }

        Ok(BytecodeProgram {
            symbols,
            instructions,
        })
    }

    /// Compila e armazena o artefato de bytecode canônico (`AC`) no `ArtifactStore`.
    pub fn compile_to_store(
        source: &str,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<ArtifactContract, UsfError> {
        let program = Self::compile(source)?;
        let canonical = canonicalize_struct(&program)?;
        store.store_payload(
            artifact_id,
            canonical.as_bytes(),
            CanonicalizationMode::Utf8NfcRfc8785Jcs,
            "application/vnd.usf.bytecode+json",
            Self::COMPONENT_ID,
            vec![sha256_digest(source.as_bytes())],
            created_at_utc,
        )
    }

    pub fn ucc(artifact_ref: String) -> UniversalComponentContract {
        UniversalComponentContract {
            schema_version: SCHEMA_UCC_V1.to_string(),
            component_id: Self::COMPONENT_ID.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            plane: Plane::P3,
            version: "0.1.0".to_string(),
            epistemic_claim: EpistemicClaim::Implemented,
            ports: vec![PortContract {
                schema_version: SCHEMA_PC_V1.to_string(),
                port_id: "bytecode_out".to_string(),
                direction: PortDirection::Out,
                port_type: PORT_TYPE_BYTECODE_V1.to_string(),
                schema_ref: bytecode_schema_ref(),
                version_range: "^0.1.0".to_string(),
                transport_binding: Some(TransportBinding::InProcessIpc),
            }],
            requested_permissions: vec!["artifact.write".to_string()],
            artifact_ref,
            policy_decision_ref: None,
            evidence_refs: Vec::new(),
        }
    }

    pub fn manifest(ucc_ref: String) -> LabManifest {
        LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "Deterministic Expression Compiler".to_string(),
            plane: Plane::P3,
            trust_zone: TrustZone::Z2,
            production_crypto_allowed: false,
            fhs_mount_policy: FhsMountPolicy::strict_for_zone(TrustZone::Z2),
            dependencies: Vec::new(),
            runtime_cycles: RuntimeCycleSpec {
                allowed: false,
                runtime_cycle_policy: None,
                startup_order: Vec::new(),
                shutdown_order: Vec::new(),
            },
            ucc_ref,
        }
    }
}

// ============================================================================
// 2. LAB-03 (P5) — VM de Pilha Determinística com Orçamento de Passos/Memória
// ============================================================================

/// Orçamento determinístico de execução da VM (`LAB-03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmBudget {
    pub max_steps: usize,
    pub max_stack_depth: usize,
    pub max_locals: usize,
}

impl Default for VmBudget {
    fn default() -> Self {
        Self {
            max_steps: 1024,
            max_stack_depth: 64,
            max_locals: 64,
        }
    }
}

/// Resultado verificável da execução da VM (`LAB-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmExecutionResult {
    pub final_value: i64,
    pub steps_executed: usize,
    pub max_stack_used: usize,
    pub bytecode_digest: String,
    pub trace_digest: String,
}

/// VM de pilha determinística real (`LAB-03`, `P5`).
#[derive(Debug, Default)]
pub struct Lab03StackVm;

impl Lab03StackVm {
    pub const COMPONENT_ID: &'static str = "usf.lab03.stack-vm";
    pub const LAB_ID: &'static str = "LAB-03";

    /// Executa `BytecodeProgram` sob orçamento determinístico de passos e pilha.
    pub fn execute_program(
        program: &BytecodeProgram,
        bytecode_digest: &str,
        budget: VmBudget,
    ) -> Result<VmExecutionResult, UsfError> {
        if program.symbols.len() > budget.max_locals {
            return Err(UsfError::ExecutionFailed {
                detail: format!(
                    "número de variáveis locais ({}) excede orçamento ({})",
                    program.symbols.len(),
                    budget.max_locals
                ),
            });
        }

        let mut stack: Vec<i64> = Vec::new();
        let mut locals: Vec<Option<i64>> = vec![None; program.symbols.len()];
        let mut steps = 0usize;
        let mut max_stack_used = 0usize;
        let mut trace_log: Vec<String> = Vec::new();

        for op in &program.instructions {
            steps += 1;
            if steps > budget.max_steps {
                return Err(UsfError::ExecutionFailed {
                    detail: format!(
                        "orçamento de passos da VM excedido (max_steps = {})",
                        budget.max_steps
                    ),
                });
            }

            match *op {
                VmOp::Push(v) => {
                    if stack.len() >= budget.max_stack_depth {
                        return Err(UsfError::ExecutionFailed {
                            detail: format!(
                                "profundidade máxima de pilha excedida ({})",
                                budget.max_stack_depth
                            ),
                        });
                    }
                    stack.push(v);
                    max_stack_used = max_stack_used.max(stack.len());
                    trace_log.push(format!("{steps}:PUSH({v})"));
                }
                VmOp::Load(slot) => {
                    let val = locals.get(slot).and_then(|v| *v).ok_or_else(|| {
                        UsfError::ExecutionFailed {
                            detail: format!("leitura de slot local não inicializado: {slot}"),
                        }
                    })?;
                    if stack.len() >= budget.max_stack_depth {
                        return Err(UsfError::ExecutionFailed {
                            detail: format!(
                                "profundidade máxima de pilha excedida ({})",
                                budget.max_stack_depth
                            ),
                        });
                    }
                    stack.push(val);
                    max_stack_used = max_stack_used.max(stack.len());
                    trace_log.push(format!("{steps}:LOAD({slot})={val}"));
                }
                VmOp::Store(slot) => {
                    let val = stack.pop().ok_or_else(|| UsfError::ExecutionFailed {
                        detail: "underflow de pilha em STORE".to_string(),
                    })?;
                    let target = locals
                        .get_mut(slot)
                        .ok_or_else(|| UsfError::ExecutionFailed {
                            detail: format!("slot local inválido: {slot}"),
                        })?;
                    *target = Some(val);
                    trace_log.push(format!("{steps}:STORE({slot})={val}"));
                }
                VmOp::Add | VmOp::Sub | VmOp::Mul | VmOp::Div => {
                    let rhs = stack.pop().ok_or_else(|| UsfError::ExecutionFailed {
                        detail: "underflow de pilha (rhs)".to_string(),
                    })?;
                    let lhs = stack.pop().ok_or_else(|| UsfError::ExecutionFailed {
                        detail: "underflow de pilha (lhs)".to_string(),
                    })?;
                    let res = match *op {
                        VmOp::Add => {
                            lhs.checked_add(rhs)
                                .ok_or_else(|| UsfError::ExecutionFailed {
                                    detail: "overflow em ADD".to_string(),
                                })?
                        }
                        VmOp::Sub => {
                            lhs.checked_sub(rhs)
                                .ok_or_else(|| UsfError::ExecutionFailed {
                                    detail: "overflow em SUB".to_string(),
                                })?
                        }
                        VmOp::Mul => {
                            lhs.checked_mul(rhs)
                                .ok_or_else(|| UsfError::ExecutionFailed {
                                    detail: "overflow em MUL".to_string(),
                                })?
                        }
                        VmOp::Div => {
                            if rhs == 0 {
                                return Err(UsfError::ExecutionFailed {
                                    detail: "divisão por zero rejeitada fail-closed".to_string(),
                                });
                            }
                            lhs.checked_div(rhs)
                                .ok_or_else(|| UsfError::ExecutionFailed {
                                    detail: "overflow em DIV".to_string(),
                                })?
                        }
                        _ => unreachable!(),
                    };
                    stack.push(res);
                    trace_log.push(format!("{steps}:{op:?}={res}"));
                }
                VmOp::Halt => {
                    let final_value = stack.pop().ok_or_else(|| UsfError::ExecutionFailed {
                        detail: "pilha vazia no HALT".to_string(),
                    })?;
                    trace_log.push(format!("{steps}:HALT={final_value}"));
                    let trace_digest = canonical_struct_digest(&trace_log)?;
                    return Ok(VmExecutionResult {
                        final_value,
                        steps_executed: steps,
                        max_stack_used,
                        bytecode_digest: bytecode_digest.to_string(),
                        trace_digest,
                    });
                }
            }
        }

        Err(UsfError::ExecutionFailed {
            detail: "programa terminou sem instrução HALT".to_string(),
        })
    }

    /// Consome o artefato de bytecode do `ArtifactStore`, executa a VM e persiste o resultado (`AC`).
    pub fn execute_from_store(
        store: &mut ArtifactStore,
        bytecode_digest: &str,
        budget: VmBudget,
        result_artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(VmExecutionResult, ArtifactContract), UsfError> {
        let stored = store.get(bytecode_digest)?;
        let program: BytecodeProgram = parse_closed_json(&stored.canonical_bytes)?;
        let result = Self::execute_program(&program, bytecode_digest, budget)?;
        let canonical = canonicalize_struct(&result)?;
        let ac = store.store_payload(
            result_artifact_id,
            canonical.as_bytes(),
            CanonicalizationMode::Utf8NfcRfc8785Jcs,
            "application/vnd.usf.vm-result+json",
            Self::COMPONENT_ID,
            vec![bytecode_digest.to_string()],
            created_at_utc,
        )?;
        Ok((result, ac))
    }

    pub fn ucc(artifact_ref: String) -> UniversalComponentContract {
        UniversalComponentContract {
            schema_version: SCHEMA_UCC_V1.to_string(),
            component_id: Self::COMPONENT_ID.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            plane: Plane::P5,
            version: "0.1.0".to_string(),
            epistemic_claim: EpistemicClaim::Implemented,
            ports: vec![
                PortContract {
                    schema_version: SCHEMA_PC_V1.to_string(),
                    port_id: "bytecode_in".to_string(),
                    direction: PortDirection::In,
                    port_type: PORT_TYPE_BYTECODE_V1.to_string(),
                    schema_ref: bytecode_schema_ref(),
                    version_range: "^0.1.0".to_string(),
                    transport_binding: Some(TransportBinding::InProcessIpc),
                },
                PortContract {
                    schema_version: SCHEMA_PC_V1.to_string(),
                    port_id: "result_out".to_string(),
                    direction: PortDirection::Out,
                    port_type: PORT_TYPE_VM_RESULT_V1.to_string(),
                    schema_ref: vm_result_schema_ref(),
                    version_range: "^0.1.0".to_string(),
                    transport_binding: Some(TransportBinding::InProcessIpc),
                },
            ],
            requested_permissions: vec!["artifact.read".to_string(), "artifact.write".to_string()],
            artifact_ref,
            policy_decision_ref: None,
            evidence_refs: Vec::new(),
        }
    }

    pub fn manifest(ucc_ref: String) -> LabManifest {
        LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "Deterministic Stack VM".to_string(),
            plane: Plane::P5,
            trust_zone: TrustZone::Z2,
            production_crypto_allowed: false,
            fhs_mount_policy: FhsMountPolicy::strict_for_zone(TrustZone::Z2),
            dependencies: vec![LabDependency {
                target_lab: Lab06ExprCompiler::LAB_ID.to_string(),
                kind: DependencyKind::H,
                version_range: "^0.1.0".to_string(),
            }],
            runtime_cycles: RuntimeCycleSpec {
                allowed: false,
                runtime_cycle_policy: None,
                startup_order: Vec::new(),
                shutdown_order: Vec::new(),
            },
            ucc_ref,
        }
    }
}

// ============================================================================
// 3. LAB-12 (P4) — Banco KV / WAL Determinístico Encadeado por SHA-256
// ============================================================================

const WAL_GENESIS_HASH: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

/// Entrada imutável do Write-Ahead Log (`WAL`) encadeada por `SHA-256`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WalEntry {
    pub index: u64,
    pub prev_hash: String,
    pub key: String,
    pub value_digest: String,
    pub value_json: String,
    pub entry_hash: String,
}

/// Snapshot determinístico exportado pelo banco KV/WAL (`LAB-12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KvWalSnapshot {
    pub wal_length: u64,
    pub head_hash: String,
    pub entries: BTreeMap<String, String>,
}

/// Motor KV/WAL determinístico real (`LAB-12`, `P4`).
#[derive(Debug, Clone, Default)]
pub struct Lab12KvWalStore {
    wal: Vec<WalEntry>,
    index: BTreeMap<String, String>,
}

impl Lab12KvWalStore {
    pub const COMPONENT_ID: &'static str = "usf.lab12.kv-wal";
    pub const LAB_ID: &'static str = "LAB-12";

    pub fn new() -> Self {
        Self::default()
    }

    /// Grava `(key, value_json)` no WAL com encadeamento criptográfico `SHA-256`,
    /// validando a chave em modo *fail-closed* contra *path traversal* e segmentos inválidos.
    pub fn put(&mut self, key: impl Into<String>, value_json: &str) -> Result<&WalEntry, UsfError> {
        let key = key.into();
        validate_kv_key(&key)?;
        let canonical_val = crate::canonical::canonicalize_jcs_str(value_json)?;
        let value_digest = sha256_digest(canonical_val.as_bytes());
        let prev_hash = self
            .wal
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| WAL_GENESIS_HASH.to_string());
        let idx = self.wal.len() as u64;
        let entry_hash = compute_wal_entry_hash(idx, &prev_hash, &key, &value_digest)?;

        let entry = WalEntry {
            index: idx,
            prev_hash,
            key: key.clone(),
            value_digest,
            value_json: canonical_val.clone(),
            entry_hash,
        };
        self.wal.push(entry);
        self.index.insert(key, canonical_val);
        Ok(self.wal.last().expect("WAL acabou de receber entrada"))
    }

    /// Consulta o valor canônico mais recente para `key`.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.index.get(key).map(String::as_str)
    }

    /// Verifica integralmente a cadeia de hashes do WAL (*fail-closed*).
    pub fn verify_wal_chain(&self) -> Result<(), UsfError> {
        let mut expected_prev = WAL_GENESIS_HASH.to_string();
        for (i, entry) in self.wal.iter().enumerate() {
            if entry.index != i as u64 {
                return Err(UsfError::ArtifactIntegrity {
                    artifact_id: Self::COMPONENT_ID.to_string(),
                    detail: format!(
                        "índice WAL fora de sequência: esperado {i}, atual {}",
                        entry.index
                    ),
                });
            }
            if entry.prev_hash != expected_prev {
                return Err(UsfError::ArtifactIntegrity {
                    artifact_id: Self::COMPONENT_ID.to_string(),
                    detail: format!("prev_hash divergente no registro WAL {i}"),
                });
            }
            let recomputed_val_digest = sha256_digest(entry.value_json.as_bytes());
            if recomputed_val_digest != entry.value_digest {
                return Err(UsfError::ArtifactIntegrity {
                    artifact_id: Self::COMPONENT_ID.to_string(),
                    detail: format!("value_digest corrompido no registro WAL {i}"),
                });
            }
            let recomputed_entry = compute_wal_entry_hash(
                entry.index,
                &entry.prev_hash,
                &entry.key,
                &entry.value_digest,
            )?;
            if recomputed_entry != entry.entry_hash {
                return Err(UsfError::ArtifactIntegrity {
                    artifact_id: Self::COMPONENT_ID.to_string(),
                    detail: format!("entry_hash corrompido no registro WAL {i}"),
                });
            }
            expected_prev = entry.entry_hash.clone();
        }
        Ok(())
    }

    /// Reconstrói o mapa KV a partir do WAL após verificar a integridade da cadeia.
    pub fn replay_from_wal(&self) -> Result<BTreeMap<String, String>, UsfError> {
        self.verify_wal_chain()?;
        let mut rebuilt = BTreeMap::new();
        for entry in &self.wal {
            rebuilt.insert(entry.key.clone(), entry.value_json.clone());
        }
        Ok(rebuilt)
    }

    /// Consome um artefato de resultado da VM (`LAB-03`) do `ArtifactStore`, persiste no WAL
    /// sob `key` e grava um artefato de snapshot (`AC`) no `ArtifactStore`.
    pub fn ingest_vm_result_from_store(
        &mut self,
        store: &mut ArtifactStore,
        key: &str,
        vm_result_digest: &str,
        snapshot_artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(KvWalSnapshot, ArtifactContract), UsfError> {
        let stored = store.get(vm_result_digest)?;
        // Valida que o artefato consumido pela porta PC é um VmExecutionResult fechado válido.
        let vm_res: VmExecutionResult = parse_closed_json(&stored.canonical_bytes)?;
        let val_json = canonicalize_struct(&vm_res)?;
        self.put(key, &val_json)?;
        self.verify_wal_chain()?;

        let head_hash = self
            .wal
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| WAL_GENESIS_HASH.to_string());
        let snapshot = KvWalSnapshot {
            wal_length: self.wal.len() as u64,
            head_hash,
            entries: self.index.clone(),
        };
        let canonical = canonicalize_struct(&snapshot)?;
        let ac = store.store_payload(
            snapshot_artifact_id,
            canonical.as_bytes(),
            CanonicalizationMode::Utf8NfcRfc8785Jcs,
            "application/vnd.usf.kv-snapshot+json",
            Self::COMPONENT_ID,
            vec![vm_result_digest.to_string()],
            created_at_utc,
        )?;
        Ok((snapshot, ac))
    }

    /// Grava `(key, value_json)` no WAL somente após enforçar `FhsMountPolicy` em `wal_path`
    /// via `ExecutionBroker` e `PolicyEngine` (isolamento `/var/z2/...`, *fail-closed*).
    pub fn put_guarded_fhs(
        &mut self,
        broker: &ExecutionBroker,
        ec: &ExecutionContract,
        policy_engine: &PolicyEngine,
        wal_path: &str,
        key: impl Into<String>,
        value_json: &str,
    ) -> Result<&WalEntry, UsfError> {
        let req = FhsAccessRequest {
            path: wal_path.to_string(),
            operation: FhsAccessOp::Write,
            actor_is_root: false,
            caller_zone: ec.trust_zone,
            artifact_digest: None,
        };
        broker.authorize_fhs_access(ec, policy_engine, &req, None)?;
        self.put(key, value_json)
    }

    /// Perfil `FhsMountPolicy` *fail-closed* canônico do `LAB-12` (`Z2`):
    /// `/var` com `RW_ZONE_SCOPED`, `/boot`/`/home`/`/root`/`/dev` em `DENY`.
    pub fn fhs_mount_policy() -> FhsMountPolicy {
        FhsMountPolicy {
            boot: BootMountMode::Deny,
            etc: EtcMountMode::RoSettingsIntentOnly,
            opt: OptMountMode::RoArtifactDigest,
            var: VarMountMode::RwZoneScoped,
            tmp: TmpMountMode::RwEphemeralNoexec,
            home: HomeMountMode::Deny,
            root: RootMountMode::Deny,
            dev: DevMountMode::Deny,
            dev_allowlist: Vec::new(),
            dev_authorized_zones: Vec::new(),
            bound_trust_zone: TrustZone::Z2,
            fhs_compatibility_matrix: BTreeMap::new(),
        }
    }

    pub fn ucc(artifact_ref: String) -> UniversalComponentContract {
        UniversalComponentContract {
            schema_version: SCHEMA_UCC_V1.to_string(),
            component_id: Self::COMPONENT_ID.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            plane: Plane::P4,
            version: "0.1.0".to_string(),
            epistemic_claim: EpistemicClaim::Implemented,
            ports: vec![
                PortContract {
                    schema_version: SCHEMA_PC_V1.to_string(),
                    port_id: "vm_result_in".to_string(),
                    direction: PortDirection::In,
                    port_type: PORT_TYPE_VM_RESULT_V1.to_string(),
                    schema_ref: vm_result_schema_ref(),
                    version_range: "^0.1.0".to_string(),
                    transport_binding: Some(TransportBinding::InProcessIpc),
                },
                PortContract {
                    schema_version: SCHEMA_PC_V1.to_string(),
                    port_id: "snapshot_out".to_string(),
                    direction: PortDirection::Out,
                    port_type: PORT_TYPE_KV_SNAPSHOT_V1.to_string(),
                    schema_ref: kv_snapshot_schema_ref(),
                    version_range: "^0.1.0".to_string(),
                    transport_binding: Some(TransportBinding::InProcessIpc),
                },
            ],
            requested_permissions: vec!["artifact.read".to_string(), "artifact.write".to_string()],
            artifact_ref,
            policy_decision_ref: None,
            evidence_refs: Vec::new(),
        }
    }

    pub fn manifest(ucc_ref: String) -> LabManifest {
        LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "Deterministic KV/WAL Storage Engine".to_string(),
            plane: Plane::P4,
            trust_zone: TrustZone::Z2,
            production_crypto_allowed: false,
            fhs_mount_policy: Self::fhs_mount_policy(),
            dependencies: vec![LabDependency {
                target_lab: Lab03StackVm::LAB_ID.to_string(),
                kind: DependencyKind::H,
                version_range: "^0.1.0".to_string(),
            }],
            runtime_cycles: RuntimeCycleSpec {
                allowed: false,
                runtime_cycle_policy: None,
                startup_order: Vec::new(),
                shutdown_order: Vec::new(),
            },
            ucc_ref,
        }
    }
}

fn validate_kv_key(key: &str) -> Result<(), UsfError> {
    if key.is_empty() || key.trim().is_empty() {
        return Err(UsfError::SchemaValidation {
            detail: "chave KV não pode ser vazia".to_string(),
        });
    }
    if key.starts_with('/') || key.ends_with('/') {
        return Err(UsfError::SchemaValidation {
            detail: format!(
                "chave KV '{key}' não pode iniciar ou terminar com '/' (rejeitado fail-closed)"
            ),
        });
    }
    if key.contains('\0') || key.contains('\\') || key.bytes().any(|b| b.is_ascii_control()) {
        return Err(UsfError::SchemaValidation {
            detail: format!(
                "chave KV '{key}' contém byte NUL, barra invertida ou caractere de controle"
            ),
        });
    }
    for segment in key.split('/') {
        if segment.is_empty() || segment.trim().is_empty() {
            return Err(UsfError::SchemaValidation {
                detail: format!("chave KV '{key}' contém segmento vazio ou inválido"),
            });
        }
        if segment == "." || segment == ".." || segment.contains("..") {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "chave KV '{key}' contém path traversal ('{segment}') rejeitado fail-closed"
                ),
            });
        }
    }
    Ok(())
}

#[derive(Serialize)]
struct WalHashPreimage<'a> {
    index: u64,
    prev_hash: &'a str,
    key: &'a str,
    value_digest: &'a str,
}

fn compute_wal_entry_hash(
    index: u64,
    prev_hash: &str,
    key: &str,
    value_digest: &str,
) -> Result<String, UsfError> {
    canonical_struct_digest(&WalHashPreimage {
        index,
        prev_hash,
        key,
        value_digest,
    })
}

// ============================================================================
// 4. LAB-01 (P1) — Controle de Sistema, Boot Verificado e Settings (/boot, /etc)
// ============================================================================

/// Laboratório de sistema `LAB-01` (`P1`, `Z1`) com perfil FHS *fail-closed* para
/// leitura verificada de `/boot`, mutação de `/etc` apenas via `SettingsIntent` aprovado
/// e allowlist mínima em `/dev`.
#[derive(Debug, Default)]
pub struct Lab01SystemControl;

impl Lab01SystemControl {
    pub const COMPONENT_ID: &'static str = "usf.lab01.system-control";
    pub const LAB_ID: &'static str = "LAB-01";

    pub fn fhs_mount_policy() -> FhsMountPolicy {
        FhsMountPolicy {
            boot: BootMountMode::RoDigestVerified,
            etc: EtcMountMode::RoSettingsIntentOnly,
            opt: OptMountMode::RoArtifactDigest,
            var: VarMountMode::RwZoneScoped,
            tmp: TmpMountMode::RwEphemeralNoexec,
            home: HomeMountMode::Deny,
            root: RootMountMode::Deny,
            dev: DevMountMode::AllowlistMinimal,
            dev_allowlist: vec!["/dev/null".to_string(), "/dev/urandom".to_string()],
            dev_authorized_zones: vec![TrustZone::Z1],
            bound_trust_zone: TrustZone::Z1,
            fhs_compatibility_matrix: BTreeMap::new(),
        }
    }

    pub fn ucc(artifact_ref: String) -> UniversalComponentContract {
        UniversalComponentContract {
            schema_version: SCHEMA_UCC_V1.to_string(),
            component_id: Self::COMPONENT_ID.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            plane: Plane::P1,
            version: "0.1.0".to_string(),
            epistemic_claim: EpistemicClaim::Implemented,
            ports: Vec::new(),
            requested_permissions: vec!["boot.verify".to_string(), "settings.apply".to_string()],
            artifact_ref,
            policy_decision_ref: None,
            evidence_refs: Vec::new(),
        }
    }

    pub fn manifest(ucc_ref: String) -> LabManifest {
        LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "System Boot & Settings Control Lab".to_string(),
            plane: Plane::P1,
            trust_zone: TrustZone::Z1,
            production_crypto_allowed: false,
            fhs_mount_policy: Self::fhs_mount_policy(),
            dependencies: Vec::new(),
            runtime_cycles: RuntimeCycleSpec {
                allowed: false,
                runtime_cycle_policy: None,
                startup_order: Vec::new(),
                shutdown_order: Vec::new(),
            },
            ucc_ref,
        }
    }

    /// Executa leitura verificada por digest sob `/boot` (bloqueia escrita ou digest ausente).
    pub fn read_boot_verified(
        broker: &ExecutionBroker,
        ec: &ExecutionContract,
        policy_engine: &PolicyEngine,
        boot_path: &str,
        expected_digest: Option<String>,
    ) -> Result<(), UsfError> {
        let req = FhsAccessRequest {
            path: boot_path.to_string(),
            operation: FhsAccessOp::Read,
            actor_is_root: false,
            caller_zone: ec.trust_zone,
            artifact_digest: expected_digest,
        };
        broker.authorize_fhs_access(ec, policy_engine, &req, None)
    }

    /// Aplica mutação sob `/etc/<setting_key>` exclusivamente com `SettingsIntent` aprovado
    /// pelo `PolicyEngine` (*fail-closed*).
    pub fn write_etc_setting_guarded(
        broker: &ExecutionBroker,
        ec: &ExecutionContract,
        policy_engine: &mut PolicyEngine,
        etc_path: &str,
        approved: Option<(&SettingsIntent, &PolicyDecision)>,
    ) -> Result<(), UsfError> {
        let req = FhsAccessRequest {
            path: etc_path.to_string(),
            operation: FhsAccessOp::Write,
            actor_is_root: false,
            caller_zone: ec.trust_zone,
            artifact_digest: None,
        };
        broker.authorize_fhs_access(ec, policy_engine, &req, approved)?;
        if let Some((intent, decision)) = approved {
            policy_engine.apply_settings_intent(intent, Some(decision))?;
        }
        Ok(())
    }

    /// Avalia uma operação FHS arbitrária sob o perfil do `LAB-01` (*fail-closed*).
    pub fn execute_fhs_op_guarded(
        broker: &ExecutionBroker,
        ec: &ExecutionContract,
        policy_engine: &PolicyEngine,
        req: &FhsAccessRequest,
        approved_settings: Option<(&SettingsIntent, &PolicyDecision)>,
    ) -> Result<(), UsfError> {
        broker.authorize_fhs_access(ec, policy_engine, req, approved_settings)
    }
}

// ============================================================================
// 5. LAB-13 (P4) — Sandbox de Dispositivos e Isolamento de Runtime (/dev, /home RO)
// ============================================================================

/// Laboratório de sistema `LAB-13` (`P4`, `Z3`) com allowlist mínima em `/dev`,
/// `/home` em `RO_NON_ROOT` e `/var` isolado em `Z3`.
#[derive(Debug, Default)]
pub struct Lab13DeviceSandbox;

impl Lab13DeviceSandbox {
    pub const COMPONENT_ID: &'static str = "usf.lab13.device-sandbox";
    pub const LAB_ID: &'static str = "LAB-13";

    pub fn fhs_mount_policy() -> FhsMountPolicy {
        FhsMountPolicy {
            boot: BootMountMode::Deny,
            etc: EtcMountMode::RoSettingsIntentOnly,
            opt: OptMountMode::RoArtifactDigest,
            var: VarMountMode::RwZoneScoped,
            tmp: TmpMountMode::RwEphemeralNoexec,
            home: HomeMountMode::RoNonRoot,
            root: RootMountMode::Deny,
            dev: DevMountMode::AllowlistMinimal,
            dev_allowlist: vec![
                "/dev/null".to_string(),
                "/dev/zero".to_string(),
                "/dev/urandom".to_string(),
            ],
            dev_authorized_zones: vec![TrustZone::Z3],
            bound_trust_zone: TrustZone::Z3,
            fhs_compatibility_matrix: BTreeMap::new(),
        }
    }

    pub fn ucc(artifact_ref: String) -> UniversalComponentContract {
        UniversalComponentContract {
            schema_version: SCHEMA_UCC_V1.to_string(),
            component_id: Self::COMPONENT_ID.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            plane: Plane::P4,
            version: "0.1.0".to_string(),
            epistemic_claim: EpistemicClaim::Implemented,
            ports: Vec::new(),
            requested_permissions: vec!["device.minimal".to_string()],
            artifact_ref,
            policy_decision_ref: None,
            evidence_refs: Vec::new(),
        }
    }

    pub fn manifest(ucc_ref: String) -> LabManifest {
        LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "Device Isolation & Runtime Sandbox Lab".to_string(),
            plane: Plane::P4,
            trust_zone: TrustZone::Z3,
            production_crypto_allowed: false,
            fhs_mount_policy: Self::fhs_mount_policy(),
            dependencies: Vec::new(),
            runtime_cycles: RuntimeCycleSpec {
                allowed: false,
                runtime_cycle_policy: None,
                startup_order: Vec::new(),
                shutdown_order: Vec::new(),
            },
            ucc_ref,
        }
    }

    /// Executa acesso controlado a dispositivo ou caminho FHS sob o perfil do `LAB-13`.
    pub fn access_fhs_guarded(
        broker: &ExecutionBroker,
        ec: &ExecutionContract,
        policy_engine: &PolicyEngine,
        req: &FhsAccessRequest,
    ) -> Result<(), UsfError> {
        broker.authorize_fhs_access(ec, policy_engine, req, None)
    }
}

// ============================================================================
// 6. LAB-22 (P5) — Workspace Efêmero e Execução de Artefatos (/home RW non-root, /var RO)
// ============================================================================

/// Laboratório de sistema `LAB-22` (`P5`, `Z4`) com `/home` em `RW_NON_ROOT`,
/// `/var` em `RO_ONLY`, `/opt` em `RO_ARTIFACT_DIGEST`, `/tmp` em `RW_EPHEMERAL_NOEXEC`
/// e `/boot`, `/root`, `/dev` estritamente em `DENY`.
#[derive(Debug, Default)]
pub struct Lab22WorkspaceRunner;

impl Lab22WorkspaceRunner {
    pub const COMPONENT_ID: &'static str = "usf.lab22.workspace-runner";
    pub const LAB_ID: &'static str = "LAB-22";

    pub fn fhs_mount_policy() -> FhsMountPolicy {
        FhsMountPolicy {
            boot: BootMountMode::Deny,
            etc: EtcMountMode::RoSettingsIntentOnly,
            opt: OptMountMode::RoArtifactDigest,
            var: VarMountMode::RoOnly,
            tmp: TmpMountMode::RwEphemeralNoexec,
            home: HomeMountMode::RwNonRoot,
            root: RootMountMode::Deny,
            dev: DevMountMode::Deny,
            dev_allowlist: Vec::new(),
            dev_authorized_zones: Vec::new(),
            bound_trust_zone: TrustZone::Z4,
            fhs_compatibility_matrix: BTreeMap::new(),
        }
    }

    pub fn ucc(artifact_ref: String) -> UniversalComponentContract {
        UniversalComponentContract {
            schema_version: SCHEMA_UCC_V1.to_string(),
            component_id: Self::COMPONENT_ID.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            plane: Plane::P5,
            version: "0.1.0".to_string(),
            epistemic_claim: EpistemicClaim::Implemented,
            ports: Vec::new(),
            requested_permissions: vec!["workspace.run".to_string()],
            artifact_ref,
            policy_decision_ref: None,
            evidence_refs: Vec::new(),
        }
    }

    pub fn manifest(ucc_ref: String) -> LabManifest {
        LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "Ephemeral Workspace & Artifact Runner Lab".to_string(),
            plane: Plane::P5,
            trust_zone: TrustZone::Z4,
            production_crypto_allowed: false,
            fhs_mount_policy: Self::fhs_mount_policy(),
            dependencies: Vec::new(),
            runtime_cycles: RuntimeCycleSpec {
                allowed: false,
                runtime_cycle_policy: None,
                startup_order: Vec::new(),
                shutdown_order: Vec::new(),
            },
            ucc_ref,
        }
    }

    /// Executa operação de workspace sob o perfil FHS *fail-closed* do `LAB-22`.
    pub fn execute_workspace_op_guarded(
        broker: &ExecutionBroker,
        ec: &ExecutionContract,
        policy_engine: &PolicyEngine,
        req: &FhsAccessRequest,
    ) -> Result<(), UsfError> {
        broker.authorize_fhs_access(ec, policy_engine, req, None)
    }
}
