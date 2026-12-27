//! Fase F6 — Bloco `P3` (*Language & Developer Toolchain*).
//!
//! Implementa os 5 laboratórios determinísticos *fail-closed* do plano `P3`
//! integrados a `LabManifest`, `UniversalComponentContract`, `PortContract`,
//! `PolicyEngine`, `ExecutionBroker`, `FhsMountPolicy` e `ArtifactStore`:
//!
//! 1. **`LAB-07` (Programming Language)**: interpretador/AST tipado determinístico
//!    com orçamento explícito de passos (`max_steps`) e profundidade de pilha/recursão
//!    (`max_depth`).
//! 2. **`LAB-14` (Package Manager)**: resolvedor de DAG acíclico determinístico +
//!    verificação estrita de *lockfile* por `SHA-256`.
//! 3. **`LAB-15` (Shell)**: parser e executor determinístico de comandos e pipelines
//!    (`|`) com *allowlist* explícita e bloqueio *fail-closed* de injeção/metacaracteres.
//! 4. **`LAB-18` (Text Editor)**: buffer de texto determinístico com limites explícitos
//!    de tamanho total e de linhas + commit atômico validado via `FhsMountPolicy`.
//! 5. **`LAB-20` (Version Control System)**: armazenamento de objetos/commits imutáveis
//!    endereçados por `SHA-256` com validação estrita de integridade e aciclicidade do grafo.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use semver::Version;
use serde::{Deserialize, Serialize};

use crate::canonical::{
    canonical_struct_digest, canonicalize_struct, normalize_nfc, sha256_digest,
};
use crate::contracts::{
    is_valid_sha256_digest, ArtifactContract, BootMountMode, CanonicalizationMode, DevMountMode,
    EpistemicClaim, EtcMountMode, EvidenceContract, EvidenceScope, EvidenceVerdict,
    ExecutionContract, FhsAccessOp, FhsAccessRequest, FhsMountPolicy, HomeMountMode, LabManifest,
    OptMountMode, Plane, PortContract, PortDirection, RootMountMode, RuntimeCycleSpec,
    TmpMountMode, TransportBinding, TrustZone, UniversalComponentContract, UsfError, VarMountMode,
    SCHEMA_EVC_V1, SCHEMA_LAB_MANIFEST_V1, SCHEMA_PC_V1, SCHEMA_UCC_V1,
};
use crate::governance::{ExecutionBroker, PolicyEngine};
use crate::labs_f7::{verify_c11_binding, C11ArtifactBinding, C11SanitizerEvidence};
use crate::store::ArtifactStore;

pub const PORT_TYPE_LANG_RECEIPT_V1: &str = "usf.p3.lang_receipt.v1";
pub const PORT_TYPE_PKG_RECEIPT_V1: &str = "usf.p3.pkg_receipt.v1";
pub const PORT_TYPE_SHELL_RECEIPT_V1: &str = "usf.p3.shell_receipt.v1";
pub const PORT_TYPE_EDITOR_RECEIPT_V1: &str = "usf.p3.editor_receipt.v1";
pub const PORT_TYPE_VCS_RECEIPT_V1: &str = "usf.p3.vcs_receipt.v1";

pub fn lang_receipt_schema_ref() -> String {
    sha256_digest(b"usf.schema.p3.lang_receipt.v1")
}

pub fn pkg_receipt_schema_ref() -> String {
    sha256_digest(b"usf.schema.p3.pkg_receipt.v1")
}

pub fn shell_receipt_schema_ref() -> String {
    sha256_digest(b"usf.schema.p3.shell_receipt.v1")
}

pub fn editor_receipt_schema_ref() -> String {
    sha256_digest(b"usf.schema.p3.editor_receipt.v1")
}

pub fn vcs_receipt_schema_ref() -> String {
    sha256_digest(b"usf.schema.p3.vcs_receipt.v1")
}

fn build_p3_evidence(
    evidence_id: String,
    lab_id: &str,
    check_id: &str,
    subject_digest: String,
    observed_at_utc: &str,
) -> Result<EvidenceContract, UsfError> {
    build_p3_evidence_with_refs(
        evidence_id,
        lab_id,
        check_id,
        subject_digest,
        Vec::new(),
        observed_at_utc,
    )
}

fn build_p3_evidence_with_refs(
    evidence_id: String,
    lab_id: &str,
    check_id: &str,
    subject_digest: String,
    extra_artifact_refs: Vec<String>,
    observed_at_utc: &str,
) -> Result<EvidenceContract, UsfError> {
    let mut artifact_refs = vec![subject_digest.clone()];
    for extra in extra_artifact_refs {
        if !artifact_refs.contains(&extra) {
            artifact_refs.push(extra);
        }
    }
    let evc = EvidenceContract {
        schema_version: SCHEMA_EVC_V1.to_string(),
        evidence_id,
        subject_artifact_digest: subject_digest,
        scope: EvidenceScope {
            lab_id: lab_id.to_string(),
            environment: "usf-p3-deterministic-sandbox".to_string(),
            constraints: vec!["fail-closed".to_string(), "no-network".to_string()],
        },
        verdict: EvidenceVerdict::Pass,
        check_id: check_id.to_string(),
        artifact_refs,
        no_auto_generalization: true,
        observed_at_utc: observed_at_utc.to_string(),
    };
    evc.validate()?;
    Ok(evc)
}

// ============================================================================
// 1. LAB-07 (P3) — Programming Language (Interpretador/AST Tipado Determinístico)
// ============================================================================

/// Tipos fechados da linguagem tipada do `LAB-07`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LangType {
    Int,
    Bool,
}

/// Valores avaliados em tempo de execução no `LAB-07`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LangValue {
    Int(i64),
    Bool(bool),
}

impl LangValue {
    pub fn lang_type(&self) -> LangType {
        match self {
            Self::Int(_) => LangType::Int,
            Self::Bool(_) => LangType::Bool,
        }
    }
}

/// Operadores binários da linguagem tipada do `LAB-07`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LangBinOp {
    Add,
    Sub,
    Mul,
    Div,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
}

/// AST fechada de expressões do `LAB-07`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "expr", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LangExpr {
    IntLit {
        value: i64,
    },
    BoolLit {
        value: bool,
    },
    Var {
        name: String,
    },
    UnaryNeg {
        operand: Box<LangExpr>,
    },
    UnaryNot {
        operand: Box<LangExpr>,
    },
    BinOp {
        op: LangBinOp,
        lhs: Box<LangExpr>,
        rhs: Box<LangExpr>,
    },
    If {
        cond: Box<LangExpr>,
        then_branch: Box<LangExpr>,
        else_branch: Box<LangExpr>,
    },
    Let {
        name: String,
        declared_type: LangType,
        value: Box<LangExpr>,
        body: Box<LangExpr>,
    },
    Call {
        fn_name: String,
        args: Vec<LangExpr>,
    },
}

/// Definição de função tipada no `LAB-07`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LangFunction {
    pub name: String,
    pub params: Vec<(String, LangType)>,
    pub return_type: LangType,
    pub body: LangExpr,
}

/// Programa completo da linguagem tipada do `LAB-07`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LangProgram {
    pub functions: Vec<LangFunction>,
    pub main: LangExpr,
}

/// Orçamento explícito de execução do interpretador `LAB-07`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterpreterBudget {
    pub max_steps: usize,
    pub max_depth: usize,
}

impl Default for InterpreterBudget {
    fn default() -> Self {
        Self {
            max_steps: 2048,
            max_depth: 64,
        }
    }
}

/// Recibo determinístico de execução do `LAB-07`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterpreterReceipt {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub c11_binding: Option<C11ArtifactBinding>,
    pub result: LangValue,
    pub result_type: LangType,
    pub steps_executed: usize,
    pub max_depth_reached: usize,
    pub program_digest: String,
    pub trace_digest: String,
}

struct InterpreterState<'a> {
    functions: BTreeMap<&'a str, &'a LangFunction>,
    budget: InterpreterBudget,
    steps: usize,
    max_depth_reached: usize,
    trace: Vec<String>,
}

impl<'a> InterpreterState<'a> {
    fn tick(&mut self, tag: &str) -> Result<(), UsfError> {
        self.steps += 1;
        if self.steps > self.budget.max_steps {
            return Err(UsfError::ExecutionFailed {
                detail: format!(
                    "LAB-07 orçamento de passos excedido (max_steps = {})",
                    self.budget.max_steps
                ),
            });
        }
        self.trace.push(format!("{}:{tag}", self.steps));
        Ok(())
    }

    fn eval(
        &mut self,
        expr: &LangExpr,
        env: &BTreeMap<String, LangValue>,
        depth: usize,
    ) -> Result<LangValue, UsfError> {
        if depth > self.budget.max_depth {
            return Err(UsfError::ExecutionFailed {
                detail: format!(
                    "LAB-07 profundidade máxima de pilha/recursão excedida (max_depth = {})",
                    self.budget.max_depth
                ),
            });
        }
        self.max_depth_reached = self.max_depth_reached.max(depth);

        match expr {
            LangExpr::IntLit { value } => {
                self.tick("INT")?;
                Ok(LangValue::Int(*value))
            }
            LangExpr::BoolLit { value } => {
                self.tick("BOOL")?;
                Ok(LangValue::Bool(*value))
            }
            LangExpr::Var { name } => {
                self.tick("VAR")?;
                env.get(name)
                    .copied()
                    .ok_or_else(|| UsfError::ExecutionFailed {
                        detail: format!("LAB-07 variável não declarada: '{name}'"),
                    })
            }
            LangExpr::UnaryNeg { operand } => {
                self.tick("NEG")?;
                match self.eval(operand, env, depth + 1)? {
                    LangValue::Int(v) => {
                        let neg = v.checked_neg().ok_or_else(|| UsfError::ExecutionFailed {
                            detail: "LAB-07 overflow em negação inteira".to_string(),
                        })?;
                        Ok(LangValue::Int(neg))
                    }
                    other => Err(UsfError::ExecutionFailed {
                        detail: format!(
                            "LAB-07 erro de tipo em UnaryNeg: esperado INT, recebido {:?}",
                            other.lang_type()
                        ),
                    }),
                }
            }
            LangExpr::UnaryNot { operand } => {
                self.tick("NOT")?;
                match self.eval(operand, env, depth + 1)? {
                    LangValue::Bool(b) => Ok(LangValue::Bool(!b)),
                    other => Err(UsfError::ExecutionFailed {
                        detail: format!(
                            "LAB-07 erro de tipo em UnaryNot: esperado BOOL, recebido {:?}",
                            other.lang_type()
                        ),
                    }),
                }
            }
            LangExpr::BinOp { op, lhs, rhs } => {
                self.tick("BINOP")?;
                let left = self.eval(lhs, env, depth + 1)?;
                let right = self.eval(rhs, env, depth + 1)?;
                eval_binop(*op, left, right)
            }
            LangExpr::If {
                cond,
                then_branch,
                else_branch,
            } => {
                self.tick("IF")?;
                match self.eval(cond, env, depth + 1)? {
                    LangValue::Bool(true) => self.eval(then_branch, env, depth + 1),
                    LangValue::Bool(false) => self.eval(else_branch, env, depth + 1),
                    other => Err(UsfError::ExecutionFailed {
                        detail: format!(
                            "LAB-07 erro de tipo em condição If: esperado BOOL, recebido {:?}",
                            other.lang_type()
                        ),
                    }),
                }
            }
            LangExpr::Let {
                name,
                declared_type,
                value,
                body,
            } => {
                self.tick("LET")?;
                if name.trim().is_empty() {
                    return Err(UsfError::ExecutionFailed {
                        detail: "LAB-07 identificador de Let não pode ser vazio".to_string(),
                    });
                }
                let evaluated = self.eval(value, env, depth + 1)?;
                if evaluated.lang_type() != *declared_type {
                    return Err(UsfError::ExecutionFailed {
                        detail: format!(
                            "LAB-07 erro de tipo em Let '{name}': declarado {:?}, recebido {:?}",
                            declared_type,
                            evaluated.lang_type()
                        ),
                    });
                }
                let mut child_env = env.clone();
                child_env.insert(name.clone(), evaluated);
                self.eval(body, &child_env, depth + 1)
            }
            LangExpr::Call { fn_name, args } => {
                self.tick("CALL")?;
                let func = *self.functions.get(fn_name.as_str()).ok_or_else(|| {
                    UsfError::ExecutionFailed {
                        detail: format!("LAB-07 função não declarada: '{fn_name}'"),
                    }
                })?;
                if args.len() != func.params.len() {
                    return Err(UsfError::ExecutionFailed {
                        detail: format!(
                            "LAB-07 aridade incorreta em '{fn_name}': esperado {}, recebido {}",
                            func.params.len(),
                            args.len()
                        ),
                    });
                }
                let mut fn_env = BTreeMap::new();
                for (arg_expr, (param_name, expected_ty)) in args.iter().zip(func.params.iter()) {
                    let arg_val = self.eval(arg_expr, env, depth + 1)?;
                    if arg_val.lang_type() != *expected_ty {
                        return Err(UsfError::ExecutionFailed {
                            detail: format!(
                                "LAB-07 erro de tipo no parâmetro '{param_name}' de '{fn_name}': esperado {:?}, recebido {:?}",
                                expected_ty,
                                arg_val.lang_type()
                            ),
                        });
                    }
                    fn_env.insert(param_name.clone(), arg_val);
                }
                let ret = self.eval(&func.body, &fn_env, depth + 1)?;
                if ret.lang_type() != func.return_type {
                    return Err(UsfError::ExecutionFailed {
                        detail: format!(
                            "LAB-07 erro de tipo no retorno de '{fn_name}': esperado {:?}, recebido {:?}",
                            func.return_type,
                            ret.lang_type()
                        ),
                    });
                }
                Ok(ret)
            }
        }
    }
}

fn eval_binop(op: LangBinOp, lhs: LangValue, rhs: LangValue) -> Result<LangValue, UsfError> {
    match (op, lhs, rhs) {
        (LangBinOp::Add, LangValue::Int(a), LangValue::Int(b)) => a
            .checked_add(b)
            .map(LangValue::Int)
            .ok_or_else(|| UsfError::ExecutionFailed {
                detail: "LAB-07 overflow em Add".to_string(),
            }),
        (LangBinOp::Sub, LangValue::Int(a), LangValue::Int(b)) => a
            .checked_sub(b)
            .map(LangValue::Int)
            .ok_or_else(|| UsfError::ExecutionFailed {
                detail: "LAB-07 overflow em Sub".to_string(),
            }),
        (LangBinOp::Mul, LangValue::Int(a), LangValue::Int(b)) => a
            .checked_mul(b)
            .map(LangValue::Int)
            .ok_or_else(|| UsfError::ExecutionFailed {
                detail: "LAB-07 overflow em Mul".to_string(),
            }),
        (LangBinOp::Div, LangValue::Int(a), LangValue::Int(b)) => {
            if b == 0 {
                return Err(UsfError::ExecutionFailed {
                    detail: "LAB-07 divisão por zero rejeitada fail-closed".to_string(),
                });
            }
            a.checked_div(b)
                .map(LangValue::Int)
                .ok_or_else(|| UsfError::ExecutionFailed {
                    detail: "LAB-07 overflow em Div".to_string(),
                })
        }
        (LangBinOp::Eq, LangValue::Int(a), LangValue::Int(b)) => Ok(LangValue::Bool(a == b)),
        (LangBinOp::Eq, LangValue::Bool(a), LangValue::Bool(b)) => Ok(LangValue::Bool(a == b)),
        (LangBinOp::Ne, LangValue::Int(a), LangValue::Int(b)) => Ok(LangValue::Bool(a != b)),
        (LangBinOp::Ne, LangValue::Bool(a), LangValue::Bool(b)) => Ok(LangValue::Bool(a != b)),
        (LangBinOp::Lt, LangValue::Int(a), LangValue::Int(b)) => Ok(LangValue::Bool(a < b)),
        (LangBinOp::Le, LangValue::Int(a), LangValue::Int(b)) => Ok(LangValue::Bool(a <= b)),
        (LangBinOp::Gt, LangValue::Int(a), LangValue::Int(b)) => Ok(LangValue::Bool(a > b)),
        (LangBinOp::Ge, LangValue::Int(a), LangValue::Int(b)) => Ok(LangValue::Bool(a >= b)),
        (LangBinOp::And, LangValue::Bool(a), LangValue::Bool(b)) => Ok(LangValue::Bool(a && b)),
        (LangBinOp::Or, LangValue::Bool(a), LangValue::Bool(b)) => Ok(LangValue::Bool(a || b)),
        _ => Err(UsfError::ExecutionFailed {
            detail: format!(
                "LAB-07 erro de tipo em {op:?}: operandos incompatíveis ({:?}, {:?})",
                lhs.lang_type(),
                rhs.lang_type()
            ),
        }),
    }
}

/// Interpretador/AST tipado determinístico (`LAB-07`, `P3`).
#[derive(Debug, Default)]
pub struct Lab07TypedInterpreter;

impl Lab07TypedInterpreter {
    pub const COMPONENT_ID: &'static str = "usf.lab07.typed-interpreter";
    pub const LAB_ID: &'static str = "LAB-07";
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

    pub fn evaluate(
        program: &LangProgram,
        budget: InterpreterBudget,
    ) -> Result<InterpreterReceipt, UsfError> {
        if budget.max_steps == 0 || budget.max_depth == 0 {
            return Err(UsfError::ExecutionFailed {
                detail: "LAB-07 orçamento exige max_steps >= 1 e max_depth >= 1".to_string(),
            });
        }

        let mut functions = BTreeMap::new();
        for func in &program.functions {
            if func.name.trim().is_empty() {
                return Err(UsfError::ExecutionFailed {
                    detail: "LAB-07 nome de função não pode ser vazio".to_string(),
                });
            }
            if functions.insert(func.name.as_str(), func).is_some() {
                return Err(UsfError::ExecutionFailed {
                    detail: format!("LAB-07 função duplicada: '{}'", func.name),
                });
            }
        }

        let program_digest = canonical_struct_digest(program)?;
        let mut state = InterpreterState {
            functions,
            budget,
            steps: 0,
            max_depth_reached: 0,
            trace: Vec::new(),
        };
        let result = state.eval(&program.main, &BTreeMap::new(), 1)?;
        let trace_digest = canonical_struct_digest(&state.trace)?;

        Ok(InterpreterReceipt {
            c11_binding: None,
            result,
            result_type: result.lang_type(),
            steps_executed: state.steps,
            max_depth_reached: state.max_depth_reached,
            program_digest,
            trace_digest,
        })
    }

    pub fn execute_to_store(
        program: &LangProgram,
        budget: InterpreterBudget,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(InterpreterReceipt, ArtifactContract, EvidenceContract), UsfError> {
        Self::persist_receipt(
            program,
            budget,
            None,
            store,
            artifact_id,
            created_at_utc,
            "chk-lab07-typed-eval",
        )
    }

    /// Executa o programa tipado, verifica `calculator.{h,c}` e vincula os digests C11
    /// ao `AC` e ao `EVC PASS` no `ArtifactStore`.
    pub fn execute_to_store_with_c11_binding(
        program: &LangProgram,
        budget: InterpreterBudget,
        repo_root: &Path,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(InterpreterReceipt, ArtifactContract, EvidenceContract), UsfError> {
        let binding = Self::verify_c11_binding(repo_root)?;
        Self::persist_receipt(
            program,
            budget,
            Some(binding),
            store,
            artifact_id,
            created_at_utc,
            "chk-lab07-typed-eval-c11-binding",
        )
    }

    /// Executa o programa tipado, verifica `calculator.{h,c}` e vincula a evidência real
    /// de execução `ASan+UBSan` (`test_calculator`) ao `AC` e ao `EVC PASS` no `ArtifactStore`.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_to_store_with_sanitizer_evidence(
        program: &LangProgram,
        budget: InterpreterBudget,
        repo_root: &Path,
        sanitizer_evidence: &C11SanitizerEvidence,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(InterpreterReceipt, ArtifactContract, EvidenceContract), UsfError> {
        let binding =
            Self::verify_c11_binding(repo_root)?.with_sanitizer_evidence(sanitizer_evidence)?;
        Self::persist_receipt(
            program,
            budget,
            Some(binding),
            store,
            artifact_id,
            created_at_utc,
            "chk-lab07-typed-eval-c11-sanitizers-parity",
        )
    }

    fn persist_receipt(
        program: &LangProgram,
        budget: InterpreterBudget,
        c11_binding: Option<C11ArtifactBinding>,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
        check_id: &str,
    ) -> Result<(InterpreterReceipt, ArtifactContract, EvidenceContract), UsfError> {
        let mut receipt = Self::evaluate(program, budget)?;
        let mut parent_digests = vec![receipt.program_digest.clone()];
        let mut extra_evc_refs = Vec::new();
        if let Some(ref binding) = c11_binding {
            let sanitizer_refs = binding.extra_evidence_digests();
            parent_digests.push(binding.header_sha256.clone());
            parent_digests.push(binding.source_sha256.clone());
            parent_digests.extend(sanitizer_refs.iter().cloned());
            extra_evc_refs.push(binding.header_sha256.clone());
            extra_evc_refs.push(binding.source_sha256.clone());
            extra_evc_refs.extend(sanitizer_refs);
        }
        receipt.c11_binding = c11_binding;

        let canonical = canonicalize_struct(&receipt)?;
        let ac = store.store_payload(
            artifact_id,
            canonical.as_bytes(),
            CanonicalizationMode::Utf8NfcRfc8785Jcs,
            "application/vnd.usf.p3.lang-receipt+json",
            Self::COMPONENT_ID,
            parent_digests,
            created_at_utc,
        )?;
        let evc = build_p3_evidence_with_refs(
            format!("evc-{artifact_id}"),
            Self::LAB_ID,
            check_id,
            ac.content_digest.clone(),
            extra_evc_refs,
            created_at_utc,
        )?;
        Ok((receipt, ac, evc))
    }

    pub fn fhs_mount_policy() -> FhsMountPolicy {
        FhsMountPolicy::strict_for_zone(TrustZone::Z2)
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
                port_id: "lang_receipt_out".to_string(),
                direction: PortDirection::Out,
                port_type: PORT_TYPE_LANG_RECEIPT_V1.to_string(),
                schema_ref: lang_receipt_schema_ref(),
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
            name: "Deterministic Typed Language Interpreter".to_string(),
            plane: Plane::P3,
            trust_zone: TrustZone::Z2,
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
}

// ============================================================================
// 2. LAB-14 (P3) — Package Manager (DAG Acíclico + Lockfile SHA-256 Estrito)
// ============================================================================

/// Especificação de pacote no grafo de dependências (`LAB-14`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageSpec {
    pub name: String,
    pub version: String,
    pub dependencies: Vec<String>,
}

/// Entrada fechada de *lockfile* vinculando nome, versão e digest `SHA-256`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockfileEntry {
    pub name: String,
    pub version: String,
    pub sha256: String,
}

/// *Lockfile* determinístico verificado pelo `LAB-14`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageLockfile {
    pub entries: BTreeMap<String, LockfileEntry>,
}

/// Manifesto de resolução de pacotes (`LAB-14`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageManifest {
    pub root_packages: Vec<String>,
    pub packages: Vec<PackageSpec>,
}

/// Recibo determinístico de resolução e verificação de pacotes (`LAB-14`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageResolutionReceipt {
    pub install_order: Vec<String>,
    pub verified_digests: BTreeMap<String, String>,
    pub lockfile_digest: String,
}

/// Gerenciador de pacotes determinístico *fail-closed* (`LAB-14`, `P3`).
#[derive(Debug, Default)]
pub struct Lab14PackageManager;

impl Lab14PackageManager {
    pub const COMPONENT_ID: &'static str = "usf.lab14.package-manager";
    pub const LAB_ID: &'static str = "LAB-14";

    /// Resolve o DAG acíclico de dependências em ordem topológica determinística e
    /// verifica *fail-closed* cada pacote contra `lockfile` e `package_blobs` (`SHA-256`).
    pub fn resolve_and_verify(
        manifest: &PackageManifest,
        lockfile: &PackageLockfile,
        package_blobs: &BTreeMap<String, Vec<u8>>,
    ) -> Result<PackageResolutionReceipt, UsfError> {
        if manifest.root_packages.is_empty() {
            return Err(UsfError::SchemaValidation {
                detail: "LAB-14 PackageManifest.root_packages não pode ser vazio".to_string(),
            });
        }

        let mut pkg_map: BTreeMap<String, &PackageSpec> = BTreeMap::new();
        for pkg in &manifest.packages {
            if pkg.name.trim().is_empty() {
                return Err(UsfError::SchemaValidation {
                    detail: "LAB-14 nome de pacote não pode ser vazio".to_string(),
                });
            }
            Version::parse(&pkg.version).map_err(|err| UsfError::SchemaValidation {
                detail: format!(
                    "LAB-14 versão SemVer inválida '{}' em '{}': {err}",
                    pkg.version, pkg.name
                ),
            })?;
            if pkg_map.insert(pkg.name.clone(), pkg).is_some() {
                return Err(UsfError::SchemaValidation {
                    detail: format!("LAB-14 pacote duplicado no manifesto: '{}'", pkg.name),
                });
            }
        }

        // Coleta subgrafo alcançável a partir de root_packages, rejeitando dependências não declaradas.
        let mut reachable: BTreeSet<String> = BTreeSet::new();
        let mut stack: Vec<String> = Vec::new();
        for root in &manifest.root_packages {
            if !pkg_map.contains_key(root) {
                return Err(UsfError::SchemaValidation {
                    detail: format!("LAB-14 pacote raiz não declarado: '{root}'"),
                });
            }
            if reachable.insert(root.clone()) {
                stack.push(root.clone());
            }
        }
        while let Some(curr) = stack.pop() {
            let spec = pkg_map[&curr];
            for dep in &spec.dependencies {
                if !pkg_map.contains_key(dep) {
                    return Err(UsfError::SchemaValidation {
                        detail: format!(
                            "LAB-14 dependência não declarada '{dep}' exigida por '{curr}'"
                        ),
                    });
                }
                if reachable.insert(dep.clone()) {
                    stack.push(dep.clone());
                }
            }
        }

        // Ordenação topológica determinística de Kahn (desempate lexicográfico via BTreeSet).
        let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
        let mut dependents: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for name in &reachable {
            in_degree.insert(name.clone(), 0);
            dependents.insert(name.clone(), Vec::new());
        }

        for name in &reachable {
            let spec = pkg_map[name];
            let unique_deps: BTreeSet<&str> =
                spec.dependencies.iter().map(String::as_str).collect();
            for dep in unique_deps {
                dependents
                    .entry(dep.to_string())
                    .or_default()
                    .push(name.clone());
                *in_degree.entry(name.clone()).or_insert(0) += 1;
            }
        }

        let mut ready: BTreeSet<String> = in_degree
            .iter()
            .filter_map(|(k, &deg)| if deg == 0 { Some(k.clone()) } else { None })
            .collect();

        let mut install_order = Vec::with_capacity(reachable.len());
        while let Some(node) = ready.pop_first() {
            install_order.push(node.clone());
            if let Some(children) = dependents.get(&node) {
                for child in children {
                    if let Some(deg) = in_degree.get_mut(child) {
                        *deg -= 1;
                        if *deg == 0 {
                            ready.insert(child.clone());
                        }
                    }
                }
            }
        }

        if install_order.len() != reachable.len() {
            let cycle_nodes: Vec<String> = in_degree
                .into_iter()
                .filter_map(|(k, deg)| if deg > 0 { Some(k) } else { None })
                .collect();
            return Err(UsfError::BuildGraphCycle { nodes: cycle_nodes });
        }

        // Verificação estrita de lockfile e SHA-256 para cada pacote resolvido.
        let mut verified_digests = BTreeMap::new();
        for pkg_name in &install_order {
            let spec = pkg_map[pkg_name];
            let lock_entry =
                lockfile
                    .entries
                    .get(pkg_name)
                    .ok_or_else(|| UsfError::ArtifactIntegrity {
                        artifact_id: pkg_name.clone(),
                        detail: format!(
                        "LAB-14 pacote '{pkg_name}' ausente no lockfile (rejeitado fail-closed)"
                    ),
                    })?;
            if lock_entry.name != *pkg_name || lock_entry.version != spec.version {
                return Err(UsfError::ArtifactIntegrity {
                    artifact_id: pkg_name.clone(),
                    detail: format!(
                        "LAB-14 lockfile diverge do manifesto para '{pkg_name}' (lockfile '{}@{}', manifesto '{}@{}')",
                        lock_entry.name, lock_entry.version, spec.name, spec.version
                    ),
                });
            }
            if !is_valid_sha256_digest(&lock_entry.sha256) {
                return Err(UsfError::ArtifactIntegrity {
                    artifact_id: pkg_name.clone(),
                    detail: format!(
                        "LAB-14 digest SHA-256 inválido no lockfile para '{pkg_name}': '{}'",
                        lock_entry.sha256
                    ),
                });
            }
            let blob = package_blobs
                .get(pkg_name)
                .ok_or_else(|| UsfError::ArtifactIntegrity {
                    artifact_id: pkg_name.clone(),
                    detail: format!("LAB-14 blob do pacote '{pkg_name}' não encontrado"),
                })?;
            let actual_digest = sha256_digest(blob);
            if actual_digest != lock_entry.sha256 {
                return Err(UsfError::ArtifactIntegrity {
                    artifact_id: pkg_name.clone(),
                    detail: format!(
                        "LAB-14 digest SHA-256 divergente para '{pkg_name}': esperado '{}', calculado '{actual_digest}'",
                        lock_entry.sha256
                    ),
                });
            }
            verified_digests.insert(pkg_name.clone(), actual_digest);
        }

        let lockfile_digest = canonical_struct_digest(lockfile)?;
        Ok(PackageResolutionReceipt {
            install_order,
            verified_digests,
            lockfile_digest,
        })
    }

    pub fn resolve_to_store(
        manifest: &PackageManifest,
        lockfile: &PackageLockfile,
        package_blobs: &BTreeMap<String, Vec<u8>>,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(PackageResolutionReceipt, ArtifactContract, EvidenceContract), UsfError> {
        let receipt = Self::resolve_and_verify(manifest, lockfile, package_blobs)?;
        let canonical = canonicalize_struct(&receipt)?;
        let ac = store.store_payload(
            artifact_id,
            canonical.as_bytes(),
            CanonicalizationMode::Utf8NfcRfc8785Jcs,
            "application/vnd.usf.p3.pkg-receipt+json",
            Self::COMPONENT_ID,
            vec![receipt.lockfile_digest.clone()],
            created_at_utc,
        )?;
        let evc = build_p3_evidence(
            format!("evc-{artifact_id}"),
            Self::LAB_ID,
            "chk-lab14-pkg-dag-lockfile",
            ac.content_digest.clone(),
            created_at_utc,
        )?;
        Ok((receipt, ac, evc))
    }

    pub fn fhs_mount_policy() -> FhsMountPolicy {
        FhsMountPolicy::strict_for_zone(TrustZone::Z2)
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
                port_id: "pkg_receipt_out".to_string(),
                direction: PortDirection::Out,
                port_type: PORT_TYPE_PKG_RECEIPT_V1.to_string(),
                schema_ref: pkg_receipt_schema_ref(),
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
            name: "Deterministic DAG & Lockfile Package Manager".to_string(),
            plane: Plane::P3,
            trust_zone: TrustZone::Z2,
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
}

// ============================================================================
// 3. LAB-15 (P3) — Shell (Parser/Executor Determinístico com Allowlist)
// ============================================================================

/// Comando individual validado no pipeline do `LAB-15`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShellCommand {
    pub program: String,
    pub args: Vec<String>,
}

/// Pipeline determinístico de comandos (`cmd1 | cmd2 | ...`) no `LAB-15`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShellPipeline {
    pub stages: Vec<ShellCommand>,
}

/// Política explícita de comandos permitidos no `LAB-15`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShellPolicy {
    pub allowed_commands: BTreeSet<String>,
    pub max_pipeline_stages: usize,
    pub max_args_per_command: usize,
}

impl ShellPolicy {
    /// Política segura padrão com comandos textuais determinísticos em memória.
    pub fn default_safe() -> Self {
        Self {
            allowed_commands: BTreeSet::from([
                "echo".to_string(),
                "upper".to_string(),
                "lower".to_string(),
                "trim".to_string(),
                "wc".to_string(),
                "grep".to_string(),
                "sort".to_string(),
                "head".to_string(),
            ]),
            max_pipeline_stages: 8,
            max_args_per_command: 16,
        }
    }
}

/// Recibo determinístico de execução do `LAB-15`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShellExecutionReceipt {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub c11_binding: Option<C11ArtifactBinding>,
    pub pipeline: ShellPipeline,
    pub stdout: String,
    pub stages_executed: usize,
    pub receipt_digest: String,
}

/// Shell restrito determinístico *fail-closed* (`LAB-15`, `P3`).
#[derive(Debug, Default)]
pub struct Lab15RestrictedShell;

impl Lab15RestrictedShell {
    pub const COMPONENT_ID: &'static str = "usf.lab15.restricted-shell";
    pub const LAB_ID: &'static str = "LAB-15";
    pub const C11_HEADER_REL: &'static str = "c-systems-labs/include/shell.h";
    pub const C11_SOURCE_REL: &'static str = "c-systems-labs/src/shell.c";

    /// Verifica a integridade dos arquivos-fonte C11 (`shell.h` e `shell.c`)
    /// e retorna seu vínculo criptográfico `SHA-256`.
    pub fn verify_c11_binding(repo_root: &Path) -> Result<C11ArtifactBinding, UsfError> {
        verify_c11_binding(
            repo_root,
            Self::C11_HEADER_REL,
            Self::C11_SOURCE_REL,
            &[
                "sh_parse_line",
                "sh_execute_pipeline",
                "SH_ERR_UNCLOSED_QUOTE",
                "SH_ERR_TOO_MANY_STAGES",
            ],
            vec!["address".to_string(), "undefined".to_string()],
        )
    }

    /// Faz parsing determinístico de comandos e pipelines (`|`) aplicando bloqueio
    /// *fail-closed* de metacaracteres/injeção e *allowlist* explícita.
    pub fn parse_pipeline(input: &str, policy: &ShellPolicy) -> Result<ShellPipeline, UsfError> {
        if policy.max_pipeline_stages == 0 {
            return Err(UsfError::PolicyDenied {
                detail: "LAB-15 ShellPolicy.max_pipeline_stages deve ser >= 1".to_string(),
            });
        }
        if input.trim().is_empty() {
            return Err(UsfError::SchemaValidation {
                detail: "LAB-15 linha de comando não pode ser vazia".to_string(),
            });
        }
        if input.contains('\0') || input.bytes().any(|b| b.is_ascii_control()) {
            return Err(UsfError::PolicyDenied {
                detail: "LAB-15 byte NUL ou caractere de controle rejeitado fail-closed"
                    .to_string(),
            });
        }

        // Bloqueio explícito e fail-closed de operadores/injeções proibidos.
        for forbidden in ["&&", "||", "$(", "${", ">>", "<<"] {
            if input.contains(forbidden) {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "LAB-15 sequência de injeção/metacaractere '{forbidden}' bloqueada fail-closed"
                    ),
                });
            }
        }
        for ch in input.chars() {
            if matches!(ch, ';' | '&' | '`' | '>' | '<' | '\\') {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "LAB-15 metacaractere não autorizado '{ch}' bloqueado fail-closed"
                    ),
                });
            }
        }

        let mut stages = Vec::new();
        for raw_stage in input.split('|') {
            let trimmed = raw_stage.trim();
            if trimmed.is_empty() {
                return Err(UsfError::SchemaValidation {
                    detail: "LAB-15 estágio vazio em pipeline rejeitado fail-closed".to_string(),
                });
            }
            let tokens = tokenize_safe_stage(trimmed)?;
            let Some((program, args)) = tokens.split_first() else {
                return Err(UsfError::SchemaValidation {
                    detail: "LAB-15 comando vazio rejeitado fail-closed".to_string(),
                });
            };
            if !policy.allowed_commands.contains(program) {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "LAB-15 comando '{program}' fora da allowlist explícita (bloqueado fail-closed)"
                    ),
                });
            }
            if args.len() > policy.max_args_per_command {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "LAB-15 comando '{program}' excedeu limite de argumentos ({} > {})",
                        args.len(),
                        policy.max_args_per_command
                    ),
                });
            }
            stages.push(ShellCommand {
                program: program.clone(),
                args: args.to_vec(),
            });
        }

        if stages.len() > policy.max_pipeline_stages {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "LAB-15 pipeline excedeu limite de estágios ({} > {})",
                    stages.len(),
                    policy.max_pipeline_stages
                ),
            });
        }

        Ok(ShellPipeline { stages })
    }

    /// Faz parsing e executa deterministicamente um pipeline em memória sem subprocessos OS.
    pub fn execute_pipeline(
        input: &str,
        policy: &ShellPolicy,
    ) -> Result<ShellExecutionReceipt, UsfError> {
        let pipeline = Self::parse_pipeline(input, policy)?;
        let mut buffer = String::new();

        for stage in &pipeline.stages {
            buffer = execute_builtin_stage(stage, &buffer)?;
        }

        let stages_executed = pipeline.stages.len();
        let receipt_digest = canonical_struct_digest(&(&pipeline, &buffer, stages_executed))?;
        Ok(ShellExecutionReceipt {
            c11_binding: None,
            pipeline,
            stdout: buffer,
            stages_executed,
            receipt_digest,
        })
    }

    pub fn execute_to_store(
        input: &str,
        policy: &ShellPolicy,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(ShellExecutionReceipt, ArtifactContract, EvidenceContract), UsfError> {
        Self::persist_receipt(
            input,
            policy,
            None,
            store,
            artifact_id,
            created_at_utc,
            "chk-lab15-shell-pipeline",
        )
    }

    /// Executa o pipeline determinístico, verifica `shell.{h,c}` e vincula os digests C11
    /// ao `AC` e ao `EVC PASS` no `ArtifactStore`.
    pub fn execute_to_store_with_c11_binding(
        input: &str,
        policy: &ShellPolicy,
        repo_root: &Path,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(ShellExecutionReceipt, ArtifactContract, EvidenceContract), UsfError> {
        let binding = Self::verify_c11_binding(repo_root)?;
        Self::persist_receipt(
            input,
            policy,
            Some(binding),
            store,
            artifact_id,
            created_at_utc,
            "chk-lab15-shell-c11-binding",
        )
    }

    /// Executa o pipeline determinístico, verifica `shell.{h,c}` e vincula a evidência real
    /// de execução `ASan+UBSan` (`test_shell`) ao `AC` e ao `EVC PASS` no `ArtifactStore`.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_to_store_with_sanitizer_evidence(
        input: &str,
        policy: &ShellPolicy,
        repo_root: &Path,
        sanitizer_evidence: &C11SanitizerEvidence,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(ShellExecutionReceipt, ArtifactContract, EvidenceContract), UsfError> {
        let binding =
            Self::verify_c11_binding(repo_root)?.with_sanitizer_evidence(sanitizer_evidence)?;
        Self::persist_receipt(
            input,
            policy,
            Some(binding),
            store,
            artifact_id,
            created_at_utc,
            "chk-lab15-shell-c11-sanitizers-parity",
        )
    }

    fn persist_receipt(
        input: &str,
        policy: &ShellPolicy,
        c11_binding: Option<C11ArtifactBinding>,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
        check_id: &str,
    ) -> Result<(ShellExecutionReceipt, ArtifactContract, EvidenceContract), UsfError> {
        let mut receipt = Self::execute_pipeline(input, policy)?;
        let mut parent_digests = vec![sha256_digest(input.as_bytes())];
        let mut extra_evc_refs = Vec::new();
        if let Some(ref binding) = c11_binding {
            let sanitizer_refs = binding.extra_evidence_digests();
            parent_digests.push(binding.header_sha256.clone());
            parent_digests.push(binding.source_sha256.clone());
            parent_digests.extend(sanitizer_refs.iter().cloned());
            extra_evc_refs.push(binding.header_sha256.clone());
            extra_evc_refs.push(binding.source_sha256.clone());
            extra_evc_refs.extend(sanitizer_refs);
        }
        receipt.c11_binding = c11_binding;

        let canonical = canonicalize_struct(&receipt)?;
        let ac = store.store_payload(
            artifact_id,
            canonical.as_bytes(),
            CanonicalizationMode::Utf8NfcRfc8785Jcs,
            "application/vnd.usf.p3.shell-receipt+json",
            Self::COMPONENT_ID,
            parent_digests,
            created_at_utc,
        )?;
        let evc = build_p3_evidence_with_refs(
            format!("evc-{artifact_id}"),
            Self::LAB_ID,
            check_id,
            ac.content_digest.clone(),
            extra_evc_refs,
            created_at_utc,
        )?;
        Ok((receipt, ac, evc))
    }

    pub fn fhs_mount_policy() -> FhsMountPolicy {
        FhsMountPolicy::strict_for_zone(TrustZone::Z2)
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
                port_id: "shell_receipt_out".to_string(),
                direction: PortDirection::Out,
                port_type: PORT_TYPE_SHELL_RECEIPT_V1.to_string(),
                schema_ref: shell_receipt_schema_ref(),
                version_range: "^0.1.0".to_string(),
                transport_binding: Some(TransportBinding::InProcessIpc),
            }],
            requested_permissions: vec!["shell.pipeline".to_string(), "artifact.write".to_string()],
            artifact_ref,
            policy_decision_ref: None,
            evidence_refs: Vec::new(),
        }
    }

    pub fn manifest(ucc_ref: String) -> LabManifest {
        LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "Deterministic Allowlisted Restricted Shell".to_string(),
            plane: Plane::P3,
            trust_zone: TrustZone::Z2,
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
}

fn tokenize_safe_stage(stage: &str) -> Result<Vec<String>, UsfError> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;

    for ch in stage.chars() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                } else {
                    current.push(ch);
                }
            }
            None => match ch {
                '\'' | '"' => quote = Some(ch),
                c if c.is_whitespace() => {
                    if !current.is_empty() {
                        tokens.push(std::mem::take(&mut current));
                    }
                }
                c => current.push(c),
            },
        }
    }

    if quote.is_some() {
        return Err(UsfError::SchemaValidation {
            detail: "LAB-15 aspas não fechadas na linha de comando".to_string(),
        });
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    Ok(tokens)
}

fn execute_builtin_stage(stage: &ShellCommand, stdin: &str) -> Result<String, UsfError> {
    match stage.program.as_str() {
        "echo" => Ok(stage.args.join(" ")),
        "upper" => Ok(stdin.to_uppercase()),
        "lower" => Ok(stdin.to_lowercase()),
        "trim" => Ok(stdin.trim().to_string()),
        "wc" => Ok(stdin.split_whitespace().count().to_string()),
        "grep" => {
            let pattern = stage
                .args
                .first()
                .ok_or_else(|| UsfError::ExecutionFailed {
                    detail: "LAB-15 comando 'grep' exige 1 argumento de padrão".to_string(),
                })?;
            let matched: Vec<&str> = stdin
                .lines()
                .filter(|line| line.contains(pattern.as_str()))
                .collect();
            Ok(matched.join("\n"))
        }
        "sort" => {
            let mut lines: Vec<&str> = stdin.lines().collect();
            lines.sort_unstable();
            Ok(lines.join("\n"))
        }
        "head" => {
            let count = match stage.args.first() {
                Some(raw) => raw
                    .parse::<usize>()
                    .map_err(|_| UsfError::ExecutionFailed {
                        detail: format!("LAB-15 argumento numérico inválido para 'head': '{raw}'"),
                    })?,
                None => 10,
            };
            let taken: Vec<&str> = stdin.lines().take(count).collect();
            Ok(taken.join("\n"))
        }
        other => Err(UsfError::ExecutionFailed {
            detail: format!("LAB-15 comando '{other}' sem executor determinístico registrado"),
        }),
    }
}

// ============================================================================
// 4. LAB-18 (P3) — Text Editor (Buffer Determinístico + Commit Atômico via FHS)
// ============================================================================

/// Limites explícitos de memória e linhas do editor `LAB-18`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditorLimits {
    pub max_total_bytes: usize,
    pub max_lines: usize,
    pub max_line_bytes: usize,
}

impl Default for EditorLimits {
    fn default() -> Self {
        Self {
            max_total_bytes: 65_536,
            max_lines: 1024,
            max_line_bytes: 1024,
        }
    }
}

/// Recibo determinístico de commit atômico do `LAB-18`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditorCommitReceipt {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub c11_binding: Option<C11ArtifactBinding>,
    pub target_path: String,
    pub line_count: usize,
    pub total_bytes: usize,
    pub content_digest: String,
    pub commit_version: u64,
}

/// Editor de texto determinístico com validação *fail-closed* via `FhsMountPolicy` (`LAB-18`, `P3`).
#[derive(Debug, Clone)]
pub struct Lab18TextEditor {
    limits: EditorLimits,
    lines: Vec<String>,
    committed_files: BTreeMap<String, String>,
    commit_counter: u64,
}

impl Lab18TextEditor {
    pub const COMPONENT_ID: &'static str = "usf.lab18.text-editor";
    pub const LAB_ID: &'static str = "LAB-18";
    pub const C11_HEADER_REL: &'static str = "c-systems-labs/include/text_editor.h";
    pub const C11_SOURCE_REL: &'static str = "c-systems-labs/src/text_editor.c";

    /// Verifica a integridade dos arquivos-fonte C11 (`text_editor.h` e `text_editor.c`)
    /// e retorna seu vínculo criptográfico `SHA-256`.
    pub fn verify_c11_binding(repo_root: &Path) -> Result<C11ArtifactBinding, UsfError> {
        verify_c11_binding(
            repo_root,
            Self::C11_HEADER_REL,
            Self::C11_SOURCE_REL,
            &[
                "te_init",
                "te_save_atomic",
                "te_validate_rel_path",
                "TE_ERR_PATH_TRAVERSAL",
            ],
            vec!["address".to_string(), "undefined".to_string()],
        )
    }

    pub fn new(limits: EditorLimits) -> Result<Self, UsfError> {
        if limits.max_total_bytes == 0 || limits.max_lines == 0 || limits.max_line_bytes == 0 {
            return Err(UsfError::SchemaValidation {
                detail:
                    "LAB-18 EditorLimits exige max_total_bytes, max_lines e max_line_bytes >= 1"
                        .to_string(),
            });
        }
        Ok(Self {
            limits,
            lines: Vec::new(),
            committed_files: BTreeMap::new(),
            commit_counter: 0,
        })
    }

    pub fn line_count(&self) -> usize {
        self.lines.len()
    }

    pub fn render(&self) -> String {
        self.lines.join("\n")
    }

    pub fn read_committed(&self, path: &str) -> Option<&str> {
        self.committed_files.get(path).map(String::as_str)
    }

    /// Insere uma linha na posição `index` de forma atômica (*fail-closed* em qualquer violação).
    pub fn insert_line(&mut self, index: usize, line: &str) -> Result<(), UsfError> {
        if index > self.lines.len() {
            return Err(UsfError::ExecutionFailed {
                detail: format!(
                    "LAB-18 índice de inserção fora de faixa: {index} > {}",
                    self.lines.len()
                ),
            });
        }
        let normalized = validate_editor_line(line, self.limits.max_line_bytes)?;
        let mut candidate = self.lines.clone();
        candidate.insert(index, normalized);
        validate_editor_buffer(&candidate, self.limits)?;
        self.lines = candidate;
        Ok(())
    }

    /// Substitui a linha em `index` de forma atômica (*fail-closed* em qualquer violação).
    pub fn replace_line(&mut self, index: usize, line: &str) -> Result<(), UsfError> {
        if index >= self.lines.len() {
            return Err(UsfError::ExecutionFailed {
                detail: format!(
                    "LAB-18 índice de substituição fora de faixa: {index} >= {}",
                    self.lines.len()
                ),
            });
        }
        let normalized = validate_editor_line(line, self.limits.max_line_bytes)?;
        let mut candidate = self.lines.clone();
        candidate[index] = normalized;
        validate_editor_buffer(&candidate, self.limits)?;
        self.lines = candidate;
        Ok(())
    }

    /// Remove a linha em `index`.
    pub fn delete_line(&mut self, index: usize) -> Result<String, UsfError> {
        if index >= self.lines.len() {
            return Err(UsfError::ExecutionFailed {
                detail: format!(
                    "LAB-18 índice de remoção fora de faixa: {index} >= {}",
                    self.lines.len()
                ),
            });
        }
        Ok(self.lines.remove(index))
    }

    /// Persiste o buffer atual de forma atômica somente após autorização *fail-closed*
    /// de `FhsMountPolicy` via `ExecutionBroker` + `PolicyEngine`, registrando recibo (`AC`)
    /// e evidência (`EVC`) no `ArtifactStore`.
    #[allow(clippy::too_many_arguments)]
    pub fn atomic_commit_guarded(
        &mut self,
        broker: &ExecutionBroker,
        ec: &ExecutionContract,
        policy_engine: &PolicyEngine,
        target_path: &str,
        actor_is_root: bool,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(EditorCommitReceipt, ArtifactContract, EvidenceContract), UsfError> {
        self.atomic_commit_guarded_inner(
            broker,
            ec,
            policy_engine,
            target_path,
            actor_is_root,
            None,
            store,
            artifact_id,
            created_at_utc,
            "chk-lab18-atomic-commit-fhs",
        )
    }

    /// Persiste o buffer de forma atômica após validação FHS e verificação criptográfica
    /// dos arquivos C11 `text_editor.{h,c}`, vinculando os digests C11 ao `AC` e ao `EVC PASS`.
    #[allow(clippy::too_many_arguments)]
    pub fn atomic_commit_guarded_with_c11_binding(
        &mut self,
        broker: &ExecutionBroker,
        ec: &ExecutionContract,
        policy_engine: &PolicyEngine,
        target_path: &str,
        actor_is_root: bool,
        repo_root: &Path,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(EditorCommitReceipt, ArtifactContract, EvidenceContract), UsfError> {
        let binding = Self::verify_c11_binding(repo_root)?;
        self.atomic_commit_guarded_inner(
            broker,
            ec,
            policy_engine,
            target_path,
            actor_is_root,
            Some(binding),
            store,
            artifact_id,
            created_at_utc,
            "chk-lab18-atomic-commit-c11-binding",
        )
    }

    /// Persiste o buffer de forma atômica após validação FHS, verificação de `text_editor.{h,c}`
    /// e evidência real de execução `ASan+UBSan` (`test_text_editor`), vinculando todos os
    /// digests ao `AC` e ao `EVC PASS` (sem mutação de estado em caso de recusa *fail-closed*).
    #[allow(clippy::too_many_arguments)]
    pub fn atomic_commit_guarded_with_sanitizer_evidence(
        &mut self,
        broker: &ExecutionBroker,
        ec: &ExecutionContract,
        policy_engine: &PolicyEngine,
        target_path: &str,
        actor_is_root: bool,
        repo_root: &Path,
        sanitizer_evidence: &C11SanitizerEvidence,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(EditorCommitReceipt, ArtifactContract, EvidenceContract), UsfError> {
        let binding =
            Self::verify_c11_binding(repo_root)?.with_sanitizer_evidence(sanitizer_evidence)?;
        self.atomic_commit_guarded_inner(
            broker,
            ec,
            policy_engine,
            target_path,
            actor_is_root,
            Some(binding),
            store,
            artifact_id,
            created_at_utc,
            "chk-lab18-atomic-commit-c11-sanitizers-parity",
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn atomic_commit_guarded_inner(
        &mut self,
        broker: &ExecutionBroker,
        ec: &ExecutionContract,
        policy_engine: &PolicyEngine,
        target_path: &str,
        actor_is_root: bool,
        c11_binding: Option<C11ArtifactBinding>,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
        check_id: &str,
    ) -> Result<(EditorCommitReceipt, ArtifactContract, EvidenceContract), UsfError> {
        validate_editor_buffer(&self.lines, self.limits)?;
        let req = FhsAccessRequest {
            path: target_path.to_string(),
            operation: FhsAccessOp::Write,
            actor_is_root,
            caller_zone: ec.trust_zone,
            artifact_digest: None,
        };
        broker.authorize_fhs_access(ec, policy_engine, &req, None)?;

        let rendered = self.render();
        let content_digest = sha256_digest(rendered.as_bytes());
        let next_version = self.commit_counter + 1;

        let mut parent_digests = vec![content_digest.clone()];
        let mut extra_evc_refs = Vec::new();
        if let Some(ref binding) = c11_binding {
            let sanitizer_refs = binding.extra_evidence_digests();
            parent_digests.push(binding.header_sha256.clone());
            parent_digests.push(binding.source_sha256.clone());
            parent_digests.extend(sanitizer_refs.iter().cloned());
            extra_evc_refs.push(binding.header_sha256.clone());
            extra_evc_refs.push(binding.source_sha256.clone());
            extra_evc_refs.extend(sanitizer_refs);
        }

        let receipt = EditorCommitReceipt {
            c11_binding,
            target_path: target_path.to_string(),
            line_count: self.lines.len(),
            total_bytes: rendered.len(),
            content_digest,
            commit_version: next_version,
        };
        let canonical = canonicalize_struct(&receipt)?;
        let ac = store.store_payload(
            artifact_id,
            canonical.as_bytes(),
            CanonicalizationMode::Utf8NfcRfc8785Jcs,
            "application/vnd.usf.p3.editor-receipt+json",
            Self::COMPONENT_ID,
            parent_digests,
            created_at_utc,
        )?;
        let evc = build_p3_evidence_with_refs(
            format!("evc-{artifact_id}"),
            Self::LAB_ID,
            check_id,
            ac.content_digest.clone(),
            extra_evc_refs,
            created_at_utc,
        )?;

        // Commit atômico efetivado somente após autorização FHS e persistência no ArtifactStore.
        self.commit_counter = next_version;
        self.committed_files
            .insert(target_path.to_string(), rendered);
        Ok((receipt, ac, evc))
    }

    /// Perfil `FhsMountPolicy` *fail-closed* do `LAB-18` (`Z2`):
    /// permite gravação em `/var/z2/...`, `/tmp/...` e `/home/...` (não-root),
    /// bloqueando `/etc` (sem `SettingsIntent`), `/boot`, `/opt`, `/root` e `/dev`.
    pub fn fhs_mount_policy() -> FhsMountPolicy {
        FhsMountPolicy {
            boot: BootMountMode::Deny,
            etc: EtcMountMode::RoSettingsIntentOnly,
            opt: OptMountMode::RoArtifactDigest,
            var: VarMountMode::RwZoneScoped,
            tmp: TmpMountMode::RwEphemeralNoexec,
            home: HomeMountMode::RwNonRoot,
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
            plane: Plane::P3,
            version: "0.1.0".to_string(),
            epistemic_claim: EpistemicClaim::Implemented,
            ports: vec![PortContract {
                schema_version: SCHEMA_PC_V1.to_string(),
                port_id: "editor_receipt_out".to_string(),
                direction: PortDirection::Out,
                port_type: PORT_TYPE_EDITOR_RECEIPT_V1.to_string(),
                schema_ref: editor_receipt_schema_ref(),
                version_range: "^0.1.0".to_string(),
                transport_binding: Some(TransportBinding::InProcessIpc),
            }],
            requested_permissions: vec!["editor.commit".to_string(), "artifact.write".to_string()],
            artifact_ref,
            policy_decision_ref: None,
            evidence_refs: Vec::new(),
        }
    }

    pub fn manifest(ucc_ref: String) -> LabManifest {
        LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "Deterministic Bounded Text Editor".to_string(),
            plane: Plane::P3,
            trust_zone: TrustZone::Z2,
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
}

fn validate_editor_line(line: &str, max_line_bytes: usize) -> Result<String, UsfError> {
    if line.contains('\0') || line.contains('\n') || line.contains('\r') {
        return Err(UsfError::SchemaValidation {
            detail: "LAB-18 linha contém NUL ou quebra de linha embutida (rejeitado fail-closed)"
                .to_string(),
        });
    }
    let normalized = normalize_nfc(line);
    if normalized.len() > max_line_bytes {
        return Err(UsfError::ExecutionFailed {
            detail: format!(
                "LAB-18 tamanho da linha ({} bytes) excede limite ({max_line_bytes} bytes)",
                normalized.len()
            ),
        });
    }
    Ok(normalized)
}

fn validate_editor_buffer(lines: &[String], limits: EditorLimits) -> Result<(), UsfError> {
    if lines.len() > limits.max_lines {
        return Err(UsfError::ExecutionFailed {
            detail: format!(
                "LAB-18 contagem de linhas ({}) excede limite ({})",
                lines.len(),
                limits.max_lines
            ),
        });
    }
    let total_bytes = if lines.is_empty() {
        0
    } else {
        lines.iter().map(String::len).sum::<usize>() + (lines.len() - 1)
    };
    if total_bytes > limits.max_total_bytes {
        return Err(UsfError::ExecutionFailed {
            detail: format!(
                "LAB-18 tamanho total do buffer ({total_bytes} bytes) excede limite ({} bytes)",
                limits.max_total_bytes
            ),
        });
    }
    Ok(())
}

// ============================================================================
// 5. LAB-20 (P3) — Version Control System (Objetos/Commits Imutáveis SHA-256)
// ============================================================================

/// Blob imutável endereçado por `SHA-256` no `LAB-20`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VcsBlob {
    pub content: String,
    pub digest: String,
}

/// Commit imutável endereçado por `SHA-256` no `LAB-20`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VcsCommit {
    pub tree: BTreeMap<String, String>,
    pub parents: Vec<String>,
    pub author: String,
    pub message: String,
    pub timestamp_utc: String,
    pub commit_digest: String,
}

#[derive(Serialize)]
struct VcsCommitPreimage<'a> {
    tree: &'a BTreeMap<String, String>,
    parents: &'a [String],
    author: &'a str,
    message: &'a str,
    timestamp_utc: &'a str,
}

fn compute_commit_digest(commit: &VcsCommit) -> Result<String, UsfError> {
    canonical_struct_digest(&VcsCommitPreimage {
        tree: &commit.tree,
        parents: &commit.parents,
        author: &commit.author,
        message: &commit.message,
        timestamp_utc: &commit.timestamp_utc,
    })
}

/// Recibo determinístico de integridade do repositório `LAB-20`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VcsVerificationReceipt {
    pub head_commit: String,
    pub commit_count: usize,
    pub blob_count: usize,
    pub graph_digest: String,
}

/// Sistema de controle de versão imutável endereçado por `SHA-256` (`LAB-20`, `P3`).
#[derive(Debug, Clone, Default)]
pub struct Lab20ContentVcs {
    blobs: BTreeMap<String, VcsBlob>,
    commits: BTreeMap<String, VcsCommit>,
}

impl Lab20ContentVcs {
    pub const COMPONENT_ID: &'static str = "usf.lab20.content-vcs";
    pub const LAB_ID: &'static str = "LAB-20";

    pub fn new() -> Self {
        Self::default()
    }

    /// Armazena um blob imutável normalizado em `NFC` e retorna seu digest `SHA-256`.
    pub fn put_blob(&mut self, content: &str) -> Result<String, UsfError> {
        let normalized = normalize_nfc(content);
        let digest = sha256_digest(normalized.as_bytes());
        if let Some(existing) = self.blobs.get(&digest) {
            if existing.content != normalized {
                return Err(UsfError::ArtifactIntegrity {
                    artifact_id: digest,
                    detail: "LAB-20 colisão ou tentativa de mutação de blob imutável".to_string(),
                });
            }
            return Ok(digest);
        }
        self.blobs.insert(
            digest.clone(),
            VcsBlob {
                content: normalized,
                digest: digest.clone(),
            },
        );
        Ok(digest)
    }

    /// Consulta um blob verificando sua integridade `SHA-256` na leitura (*fail-closed*).
    pub fn get_blob(&self, digest: &str) -> Result<&VcsBlob, UsfError> {
        let blob = self
            .blobs
            .get(digest)
            .ok_or_else(|| UsfError::ArtifactNotFound {
                digest: digest.to_string(),
            })?;
        let recomputed = sha256_digest(blob.content.as_bytes());
        if recomputed != digest || recomputed != blob.digest {
            return Err(UsfError::ArtifactIntegrity {
                artifact_id: digest.to_string(),
                detail: format!(
                    "LAB-20 digest do blob adulterado: esperado '{digest}', calculado '{recomputed}'"
                ),
            });
        }
        Ok(blob)
    }

    /// Cria um commit imutável verificando existência de todos os blobs e parents (*fail-closed*).
    pub fn commit(
        &mut self,
        tree: BTreeMap<String, String>,
        parents: Vec<String>,
        author: &str,
        message: &str,
        timestamp_utc: &str,
    ) -> Result<VcsCommit, UsfError> {
        if author.trim().is_empty() || message.trim().is_empty() || timestamp_utc.trim().is_empty()
        {
            return Err(UsfError::SchemaValidation {
                detail: "LAB-20 author, message e timestamp_utc são obrigatórios".to_string(),
            });
        }
        for (path, blob_digest) in &tree {
            validate_vcs_tree_path(path)?;
            if !is_valid_sha256_digest(blob_digest) || !self.blobs.contains_key(blob_digest) {
                return Err(UsfError::ArtifactIntegrity {
                    artifact_id: blob_digest.clone(),
                    detail: format!(
                        "LAB-20 árvore referencia blob ausente ou inválido '{blob_digest}' em '{path}'"
                    ),
                });
            }
        }
        let mut seen_parents = BTreeSet::new();
        for parent in &parents {
            if !seen_parents.insert(parent.as_str()) {
                return Err(UsfError::SchemaValidation {
                    detail: format!("LAB-20 parent duplicado no commit: '{parent}'"),
                });
            }
            if !is_valid_sha256_digest(parent) || !self.commits.contains_key(parent) {
                return Err(UsfError::ArtifactIntegrity {
                    artifact_id: parent.clone(),
                    detail: format!("LAB-20 parent ausente no repositório: '{parent}'"),
                });
            }
        }

        let mut commit = VcsCommit {
            tree,
            parents,
            author: normalize_nfc(author),
            message: normalize_nfc(message),
            timestamp_utc: timestamp_utc.to_string(),
            commit_digest: String::new(),
        };
        commit.commit_digest = compute_commit_digest(&commit)?;
        self.commits
            .insert(commit.commit_digest.clone(), commit.clone());
        Ok(commit)
    }

    /// Ingere um commit externo validando *fail-closed* digest, parents, blobs e aciclicidade.
    pub fn ingest_commit(&mut self, commit: VcsCommit) -> Result<(), UsfError> {
        let recomputed = compute_commit_digest(&commit)?;
        if recomputed != commit.commit_digest {
            return Err(UsfError::ArtifactIntegrity {
                artifact_id: commit.commit_digest.clone(),
                detail: format!(
                    "LAB-20 commit_digest adulterado: declarado '{}', calculado '{recomputed}'",
                    commit.commit_digest
                ),
            });
        }
        for (path, blob_digest) in &commit.tree {
            validate_vcs_tree_path(path)?;
            if !self.blobs.contains_key(blob_digest) {
                return Err(UsfError::ArtifactIntegrity {
                    artifact_id: blob_digest.clone(),
                    detail: format!("LAB-20 blob ausente '{blob_digest}' referenciado em '{path}'"),
                });
            }
        }
        for parent in &commit.parents {
            if !self.commits.contains_key(parent) {
                return Err(UsfError::ArtifactIntegrity {
                    artifact_id: parent.clone(),
                    detail: format!("LAB-20 parent ausente '{parent}'"),
                });
            }
        }
        self.commits.insert(commit.commit_digest.clone(), commit);
        self.verify_graph_integrity()
    }

    /// Injeta corrupção/ciclo interno apenas para validação adversarial de `verify_graph_integrity`.
    pub fn inject_raw_commit_for_test(&mut self, commit: VcsCommit) {
        self.commits.insert(commit.commit_digest.clone(), commit);
    }

    /// Injeta adulteração de blob apenas para validação adversarial de `verify_graph_integrity`.
    pub fn tamper_blob_for_test(&mut self, digest: &str, new_content: &str) -> bool {
        if let Some(blob) = self.blobs.get_mut(digest) {
            blob.content = new_content.to_string();
            return true;
        }
        false
    }

    /// Valida integralmente blobs, digests de commits, referências de parents e aciclicidade
    /// do DAG de commits (*fail-closed*).
    pub fn verify_graph_integrity(&self) -> Result<(), UsfError> {
        for (key, blob) in &self.blobs {
            let recomputed = sha256_digest(blob.content.as_bytes());
            if recomputed != *key || recomputed != blob.digest {
                return Err(UsfError::ArtifactIntegrity {
                    artifact_id: key.clone(),
                    detail: format!(
                        "LAB-20 integridade de blob violada: esperado '{key}', calculado '{recomputed}'"
                    ),
                });
            }
        }

        // 1. Verifica existência de parents e aciclicidade do DAG de commits (DFS 3 cores).
        for (key, commit) in &self.commits {
            for parent in &commit.parents {
                if !self.commits.contains_key(parent) {
                    return Err(UsfError::ArtifactIntegrity {
                        artifact_id: parent.clone(),
                        detail: format!(
                            "LAB-20 commit '{key}' referencia parent ausente '{parent}'"
                        ),
                    });
                }
            }
        }
        let mut color: BTreeMap<&str, u8> = BTreeMap::new();
        for commit_id in self.commits.keys() {
            if color.get(commit_id.as_str()).copied().unwrap_or(0) == 0 {
                detect_vcs_cycle(commit_id, &self.commits, &mut color)?;
            }
        }

        // 2. Verifica integridade criptográfica SHA-256 de todos os commits e blobs referenciados.
        for (key, commit) in &self.commits {
            let recomputed = compute_commit_digest(commit)?;
            if recomputed != *key || recomputed != commit.commit_digest {
                return Err(UsfError::ArtifactIntegrity {
                    artifact_id: key.clone(),
                    detail: format!(
                        "LAB-20 integridade de commit violada: esperado '{key}', calculado '{recomputed}'"
                    ),
                });
            }
            for (path, blob_digest) in &commit.tree {
                validate_vcs_tree_path(path)?;
                if !self.blobs.contains_key(blob_digest) {
                    return Err(UsfError::ArtifactIntegrity {
                        artifact_id: blob_digest.clone(),
                        detail: format!(
                            "LAB-20 commit '{key}' referencia blob ausente '{blob_digest}'"
                        ),
                    });
                }
            }
        }

        Ok(())
    }

    /// Verifica a integridade do grafo e persiste o recibo (`AC`) + evidência (`EVC`)
    /// no `ArtifactStore`.
    pub fn snapshot_to_store(
        &self,
        head_commit: &str,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(VcsVerificationReceipt, ArtifactContract, EvidenceContract), UsfError> {
        self.verify_graph_integrity()?;
        if !self.commits.contains_key(head_commit) {
            return Err(UsfError::ArtifactNotFound {
                digest: head_commit.to_string(),
            });
        }
        let graph_digest = canonical_struct_digest(&(&self.blobs, &self.commits))?;
        let receipt = VcsVerificationReceipt {
            head_commit: head_commit.to_string(),
            commit_count: self.commits.len(),
            blob_count: self.blobs.len(),
            graph_digest,
        };
        let canonical = canonicalize_struct(&receipt)?;
        let ac = store.store_payload(
            artifact_id,
            canonical.as_bytes(),
            CanonicalizationMode::Utf8NfcRfc8785Jcs,
            "application/vnd.usf.p3.vcs-receipt+json",
            Self::COMPONENT_ID,
            vec![head_commit.to_string()],
            created_at_utc,
        )?;
        let evc = build_p3_evidence(
            format!("evc-{artifact_id}"),
            Self::LAB_ID,
            "chk-lab20-vcs-graph-integrity",
            ac.content_digest.clone(),
            created_at_utc,
        )?;
        Ok((receipt, ac, evc))
    }

    pub fn fhs_mount_policy() -> FhsMountPolicy {
        FhsMountPolicy::strict_for_zone(TrustZone::Z2)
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
                port_id: "vcs_receipt_out".to_string(),
                direction: PortDirection::Out,
                port_type: PORT_TYPE_VCS_RECEIPT_V1.to_string(),
                schema_ref: vcs_receipt_schema_ref(),
                version_range: "^0.1.0".to_string(),
                transport_binding: Some(TransportBinding::InProcessIpc),
            }],
            requested_permissions: vec!["vcs.commit".to_string(), "artifact.write".to_string()],
            artifact_ref,
            policy_decision_ref: None,
            evidence_refs: Vec::new(),
        }
    }

    pub fn manifest(ucc_ref: String) -> LabManifest {
        LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "Immutable SHA-256 Content-Addressed VCS".to_string(),
            plane: Plane::P3,
            trust_zone: TrustZone::Z2,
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
}

fn validate_vcs_tree_path(path: &str) -> Result<(), UsfError> {
    if path.is_empty()
        || path.trim().is_empty()
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\0')
        || path.contains('\\')
        || path.bytes().any(|b| b.is_ascii_control())
    {
        return Err(UsfError::SchemaValidation {
            detail: format!("LAB-20 caminho inválido na árvore de commit: '{path}'"),
        });
    }
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains("..") {
            return Err(UsfError::SchemaValidation {
                detail: format!("LAB-20 segmento inválido '{seg}' na árvore de commit '{path}'"),
            });
        }
    }
    Ok(())
}

fn detect_vcs_cycle<'a>(
    node: &'a str,
    commits: &'a BTreeMap<String, VcsCommit>,
    color: &mut BTreeMap<&'a str, u8>,
) -> Result<(), UsfError> {
    color.insert(node, 1); // Cinza (em visita)
    if let Some(commit) = commits.get(node) {
        for parent in &commit.parents {
            match color.get(parent.as_str()).copied().unwrap_or(0) {
                1 => {
                    return Err(UsfError::BuildGraphCycle {
                        nodes: vec![node.to_string(), parent.clone()],
                    });
                }
                0 => detect_vcs_cycle(parent.as_str(), commits, color)?,
                _ => {}
            }
        }
    }
    color.insert(node, 2); // Preto (concluído)
    Ok(())
}
