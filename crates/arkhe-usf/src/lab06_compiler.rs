//! Compilador determinístico `LAB-06` (`P3`): lexer, AST, parser recursivo
//! descendente, gerador de bytecode (`BytecodeProgram`) e manifesto.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::canonical::{canonical_struct_digest, canonicalize_struct, sha256_digest};
use crate::contracts::{
    ArtifactContract, CanonicalizationMode, EpistemicClaim, EvidenceContract, EvidenceScope,
    EvidenceVerdict, FhsMountPolicy, LabManifest, Plane, PortContract, PortDirection,
    RuntimeCycleSpec, TransportBinding, TrustZone, UniversalComponentContract, UsfError,
    SCHEMA_EVC_V1, SCHEMA_LAB_MANIFEST_V1, SCHEMA_PC_V1, SCHEMA_UCC_V1,
};
use crate::labs::{bytecode_schema_ref, PORT_TYPE_BYTECODE_V1};
use crate::labs_f7::{verify_c11_binding, C11ArtifactBinding, C11SanitizerEvidence};
use crate::store::ArtifactStore;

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

/// Recibo determinístico fechado do compilador `LAB-06` vinculado ao artefato C11
/// `c-systems-labs/src/calculator.c` (`include/calculator.h`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompilerC11Receipt {
    pub c11_binding: C11ArtifactBinding,
    pub bytecode_digest: String,
    pub symbol_count: usize,
    pub instruction_count: usize,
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
    pub const C11_HEADER_REL: &'static str = "c-systems-labs/include/calculator.h";
    pub const C11_SOURCE_REL: &'static str = "c-systems-labs/src/calculator.c";

    /// Verifica a integridade dos arquivos-fonte C11 (`calculator.h` e `calculator.c`)
    /// e retorna seu vínculo criptográfico `SHA-256`.
    pub fn verify_c11_binding(repo_root: &Path) -> Result<C11ArtifactBinding, UsfError> {
        verify_c11_binding(
            repo_root,
            Self::C11_HEADER_REL,
            Self::C11_SOURCE_REL,
            &[
                "calc_tokenize",
                "calc_eval",
                "CALC_ERR_DIV_BY_ZERO",
                "CALC_ERR_OVERFLOW",
            ],
            vec!["address".to_string(), "undefined".to_string()],
        )
    }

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

    /// Compila o código-fonte, verifica o vínculo criptográfico com `calculator.{h,c}`
    /// e persiste o recibo `CompilerC11Receipt` (`AC`) + evidência `EVC PASS` no `ArtifactStore`.
    pub fn compile_to_store_with_c11_binding(
        source: &str,
        repo_root: &Path,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(CompilerC11Receipt, ArtifactContract, EvidenceContract), UsfError> {
        let binding = Self::verify_c11_binding(repo_root)?;
        Self::persist_c11_receipt(
            source,
            binding,
            store,
            artifact_id,
            created_at_utc,
            "chk-lab06-compiler-c11-binding",
        )
    }

    /// Compila o código-fonte, verifica `calculator.{h,c}` e vincula a evidência real de
    /// execução `ASan+UBSan` (`test_calculator`) ao `AC` e ao `EVC PASS` no `ArtifactStore`.
    pub fn compile_to_store_with_sanitizer_evidence(
        source: &str,
        repo_root: &Path,
        sanitizer_evidence: &C11SanitizerEvidence,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(CompilerC11Receipt, ArtifactContract, EvidenceContract), UsfError> {
        let binding =
            Self::verify_c11_binding(repo_root)?.with_sanitizer_evidence(sanitizer_evidence)?;
        Self::persist_c11_receipt(
            source,
            binding,
            store,
            artifact_id,
            created_at_utc,
            "chk-lab06-compiler-c11-sanitizers-parity",
        )
    }

    fn persist_c11_receipt(
        source: &str,
        binding: C11ArtifactBinding,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
        check_id: &str,
    ) -> Result<(CompilerC11Receipt, ArtifactContract, EvidenceContract), UsfError> {
        let program = Self::compile(source)?;
        let bytecode_digest = canonical_struct_digest(&program)?;
        let symbol_count = program.symbols.len();
        let instruction_count = program.instructions.len();

        let extra_refs = binding.extra_evidence_digests();
        let mut parent_digests = vec![
            sha256_digest(source.as_bytes()),
            binding.header_sha256.clone(),
            binding.source_sha256.clone(),
        ];
        parent_digests.extend(extra_refs.iter().cloned());

        let mut evc_refs = vec![binding.header_sha256.clone(), binding.source_sha256.clone()];
        evc_refs.extend(extra_refs);

        let receipt = CompilerC11Receipt {
            c11_binding: binding,
            bytecode_digest,
            symbol_count,
            instruction_count,
        };
        let canonical = canonicalize_struct(&receipt)?;
        let ac = store.store_payload(
            artifact_id,
            canonical.as_bytes(),
            CanonicalizationMode::Utf8NfcRfc8785Jcs,
            "application/vnd.usf.p3.compiler-c11-receipt+json",
            Self::COMPONENT_ID,
            parent_digests,
            created_at_utc,
        )?;
        let mut artifact_refs = vec![ac.content_digest.clone()];
        for extra in evc_refs {
            if !artifact_refs.contains(&extra) {
                artifact_refs.push(extra);
            }
        }
        let evc = EvidenceContract {
            schema_version: SCHEMA_EVC_V1.to_string(),
            evidence_id: format!("evc-{artifact_id}"),
            subject_artifact_digest: ac.content_digest.clone(),
            scope: EvidenceScope {
                lab_id: Self::LAB_ID.to_string(),
                environment: "usf-p3-deterministic-sandbox".to_string(),
                constraints: vec!["fail-closed".to_string(), "no-network".to_string()],
            },
            verdict: EvidenceVerdict::Pass,
            check_id: check_id.to_string(),
            artifact_refs,
            no_auto_generalization: true,
            observed_at_utc: created_at_utc.to_string(),
        };
        evc.validate()?;
        Ok((receipt, ac, evc))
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
