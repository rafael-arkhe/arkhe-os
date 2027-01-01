use std::ops::Deref;
use std::path::PathBuf;
use std::sync::mpsc::{self, TryRecvError};
use std::time::{Duration, Instant};

use ratatui::widgets::TableState;

use crate::data::DataSource;
use crate::screens::{UsfCriticalAction, UsfStudioState};

/// TTL padrão para avisos transitórios exibidos na barra de status.
pub const DEFAULT_NOTICE_TTL: Duration = Duration::from_secs(3);

/// Aviso transitório exibido na barra de status com expiração determinística por TTL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusNotice {
    pub message: String,
    pub expires_at: Instant,
}

impl StatusNotice {
    pub fn new(message: impl Into<String>, expires_at: Instant) -> Self {
        Self {
            message: message.into(),
            expires_at,
        }
    }

    pub fn is_expired(&self, now: Instant) -> bool {
        now >= self.expires_at
    }
}

impl Deref for StatusNotice {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.message
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Dashboard,
    Gates,
    WormGraph,
    Invariants,
    Infer,
    Artifacts,
    Governance,
    UsfStudio,
}

impl Screen {
    pub const ALL: [Screen; 8] = [
        Screen::Dashboard,
        Screen::Gates,
        Screen::WormGraph,
        Screen::Invariants,
        Screen::Infer,
        Screen::Artifacts,
        Screen::Governance,
        Screen::UsfStudio,
    ];

    pub fn title(self) -> &'static str {
        self.title_for(arkhe_l10n::Locale::active())
    }

    pub fn title_for(self, locale: arkhe_l10n::Locale) -> &'static str {
        match self {
            Screen::Dashboard => arkhe_l10n::t_for(locale, "tui.screen.dashboard"),
            Screen::Gates => arkhe_l10n::t_for(locale, "tui.screen.gates"),
            Screen::WormGraph => arkhe_l10n::t_for(locale, "tui.screen.wormgraph"),
            Screen::Invariants => arkhe_l10n::t_for(locale, "tui.screen.invariants"),
            Screen::Infer => arkhe_l10n::t_for(locale, "tui.screen.infer"),
            Screen::Artifacts => {
                if arkhe_l10n::contains_key("tui.screen.artifacts") {
                    arkhe_l10n::t_for(locale, "tui.screen.artifacts")
                } else {
                    match locale {
                        arkhe_l10n::Locale::EnUs => "Artifacts",
                        _ => "Artefatos",
                    }
                }
            }
            Screen::Governance => {
                if arkhe_l10n::contains_key("tui.screen.governance") {
                    arkhe_l10n::t_for(locale, "tui.screen.governance")
                } else {
                    match locale {
                        arkhe_l10n::Locale::EnUs => "Governance",
                        _ => "Governança",
                    }
                }
            }
            Screen::UsfStudio => {
                if arkhe_l10n::contains_key("tui.screen.usf_studio") {
                    arkhe_l10n::t_for(locale, "tui.screen.usf_studio")
                } else {
                    "USF P7 Studio"
                }
            }
        }
    }

    pub fn index(self) -> usize {
        match self {
            Screen::Dashboard => 0,
            Screen::Gates => 1,
            Screen::WormGraph => 2,
            Screen::Invariants => 3,
            Screen::Infer => 4,
            Screen::Artifacts => 5,
            Screen::Governance => 6,
            Screen::UsfStudio => 7,
        }
    }
}

/// Modal de confirmação pendente para ações críticas antes da execução.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingConfirmModal {
    ExportSnapshot,
    GovernanceVote { proposal_id: String, title: String },
    UsfCriticalAction(UsfCriticalAction),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    Navigation,
    Content,
    Detail,
}

#[derive(Debug)]
pub struct App {
    pub screen: Screen,
    pub focus: Focus,
    pub selected: usize,
    pub show_detail: bool,
    pub show_help: bool,
    pub filter_active: bool,
    pub filter_query: String,
    pub status_notice: Option<StatusNotice>,
    pub should_quit: bool,
    pub wormgraph_selected: usize,
    pub invariants_selected: usize,
    pub artifacts_selected: usize,
    pub governance_selected: usize,
    pub wormgraph_table_state: TableState,
    pub invariants_table_state: TableState,
    pub artifacts_table_state: TableState,
    pub governance_table_state: TableState,
    pub usf_table_state: TableState,
    pub usf: UsfStudioState,
    pub detail_scroll: u16,
    pub wormgraph_limit: usize,
    pub snapshot_dir: Option<PathBuf>,
    pub pending_snapshot: Option<mpsc::Receiver<Result<PathBuf, String>>>,
    pub pending_confirm: Option<PendingConfirmModal>,
}

impl Default for App {
    fn default() -> Self {
        let mut wormgraph_table_state = TableState::default();
        wormgraph_table_state.select(Some(0));
        let mut invariants_table_state = TableState::default();
        invariants_table_state.select(Some(0));
        let mut artifacts_table_state = TableState::default();
        artifacts_table_state.select(Some(0));
        let mut governance_table_state = TableState::default();
        governance_table_state.select(Some(0));
        let mut usf_table_state = TableState::default();
        usf_table_state.select(Some(0));
        Self {
            screen: Screen::Dashboard,
            focus: Focus::Navigation,
            selected: 0,
            show_detail: false,
            show_help: false,
            filter_active: false,
            filter_query: String::new(),
            status_notice: None,
            should_quit: false,
            wormgraph_selected: 0,
            invariants_selected: 0,
            artifacts_selected: 0,
            governance_selected: 0,
            wormgraph_table_state,
            invariants_table_state,
            artifacts_table_state,
            governance_table_state,
            usf_table_state,
            usf: UsfStudioState::new(),
            detail_scroll: 0,
            wormgraph_limit: 50,
            snapshot_dir: None,
            pending_snapshot: None,
            pending_confirm: None,
        }
    }
}

impl App {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset_screen_overlays(&mut self) {
        self.show_detail = false;
        self.detail_scroll = 0;
        self.show_help = false;
        self.pending_confirm = None;
        self.filter_active = false;
        self.filter_query.clear();
        self.status_notice = None;
        self.usf.active_modal = None;
        self.usf.agi.active_modal = None;
    }

    pub fn open_confirm(&mut self, modal: PendingConfirmModal) {
        self.pending_confirm = Some(modal);
    }

    pub fn take_confirm(&mut self) -> Option<PendingConfirmModal> {
        self.pending_confirm.take()
    }

    pub fn cancel_confirm(&mut self) {
        self.pending_confirm = None;
    }

    pub fn clear_filter(&mut self) {
        self.filter_active = false;
        self.filter_query.clear();
        match self.screen {
            Screen::WormGraph => {
                self.wormgraph_selected = 0;
                self.wormgraph_table_state.select(Some(0));
            }
            Screen::Invariants => {
                self.invariants_selected = 0;
                self.invariants_table_state.select(Some(0));
            }
            Screen::Artifacts => {
                self.artifacts_selected = 0;
                self.artifacts_table_state.select(Some(0));
            }
            Screen::Governance => {
                self.governance_selected = 0;
                self.governance_table_state.select(Some(0));
            }
            Screen::UsfStudio => {
                self.usf.filter.reset();
                self.usf.selected = 0;
                self.usf.agi.selected = 0;
                self.usf_table_state.select(Some(0));
            }
            _ => {}
        }
    }

    pub fn toggle_help(&mut self) {
        self.show_help = !self.show_help;
    }

    pub fn set_notice(&mut self, notice: impl Into<String>) {
        self.set_notice_at(notice, Instant::now(), DEFAULT_NOTICE_TTL);
    }

    pub fn set_notice_at(&mut self, notice: impl Into<String>, now: Instant, ttl: Duration) {
        self.status_notice = Some(StatusNotice::new(notice, now + ttl));
    }

    pub fn clear_notice(&mut self) {
        self.status_notice = None;
    }

    /// Expira `status_notice` quando o instante `now` atinge ou ultrapassa `expires_at`.
    pub fn expire_notice_if_due(&mut self, now: Instant) -> bool {
        if self
            .status_notice
            .as_ref()
            .is_some_and(|notice| notice.is_expired(now))
        {
            self.status_notice = None;
            true
        } else {
            false
        }
    }

    pub fn notice_text(&self) -> Option<&str> {
        self.status_notice.as_deref()
    }

    /// Registra o receptor de uma exportação de snapshot em andamento.
    pub fn set_pending_snapshot(&mut self, rx: mpsc::Receiver<Result<PathBuf, String>>) {
        self.pending_snapshot = Some(rx);
    }

    /// Coleta de forma não-bloqueante o resultado da exportação de snapshot JSON e atualiza o notice.
    pub fn poll_snapshot_export(&mut self) -> bool {
        let outcome = match self.pending_snapshot.as_ref() {
            Some(rx) => match rx.try_recv() {
                Ok(res) => Some(res),
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Disconnected) => Some(Err("worker disconnected".into())),
            },
            None => None,
        };

        if let Some(result) = outcome {
            self.pending_snapshot = None;
            match result {
                Ok(path) => {
                    let path_str = path.display().to_string();
                    self.set_notice(arkhe_l10n::t_fmt(
                        "tui.notice.snapshot_saved",
                        &[("path", &path_str)],
                    ));
                }
                Err(err) => {
                    self.set_notice(arkhe_l10n::t_fmt(
                        "tui.notice.snapshot_error",
                        &[("error", &err)],
                    ));
                }
            }
            true
        } else {
            false
        }
    }

    pub fn next_screen(&mut self) {
        let i = (self.screen.index() + 1) % Screen::ALL.len();
        self.screen = Screen::ALL[i];
        self.reset_screen_overlays();
    }

    pub fn prev_screen(&mut self) {
        let i = if self.screen.index() == 0 {
            Screen::ALL.len() - 1
        } else {
            self.screen.index() - 1
        };
        self.screen = Screen::ALL[i];
        self.reset_screen_overlays();
    }

    pub fn set_screen(&mut self, s: Screen) {
        self.screen = s;
        self.reset_screen_overlays();
    }

    pub fn clamp_selection(&mut self, data: &dyn DataSource) {
        match self.screen {
            Screen::WormGraph => {
                let events = data.worm_events(self.wormgraph_limit);
                let len =
                    crate::screens::wormgraph::filter_events(&events, &self.filter_query).len();
                self.wormgraph_selected = if len == 0 {
                    0
                } else {
                    self.wormgraph_selected.min(len - 1)
                };
                self.wormgraph_table_state
                    .select((len > 0).then_some(self.wormgraph_selected));
            }
            Screen::Invariants => {
                let invariants = data.invariants();
                let len =
                    crate::screens::invariants::filter_invariants(&invariants, &self.filter_query)
                        .len();
                self.invariants_selected = if len == 0 {
                    0
                } else {
                    self.invariants_selected.min(len - 1)
                };
                self.invariants_table_state
                    .select((len > 0).then_some(self.invariants_selected));
            }
            Screen::Artifacts => {
                let artifacts = data.artifacts();
                let len =
                    crate::screens::artifacts::filter_artifacts(&artifacts, &self.filter_query)
                        .len();
                self.artifacts_selected = if len == 0 {
                    0
                } else {
                    self.artifacts_selected.min(len - 1)
                };
                self.artifacts_table_state
                    .select((len > 0).then_some(self.artifacts_selected));
            }
            Screen::Governance => {
                let proposals = data.governance_proposals();
                let len =
                    crate::screens::governance::filter_proposals(&proposals, &self.filter_query)
                        .len();
                self.governance_selected = if len == 0 {
                    0
                } else {
                    self.governance_selected.min(len - 1)
                };
                self.governance_table_state
                    .select((len > 0).then_some(self.governance_selected));
            }
            Screen::UsfStudio => {
                self.usf.clamp_selection(&self.filter_query);
                let len = self.usf.current_item_count(&self.filter_query);
                self.usf_table_state
                    .select((len > 0).then_some(self.usf.selected));
            }
            _ => {}
        }
    }

    pub fn scroll_down(&mut self, data: &dyn DataSource) {
        match self.screen {
            Screen::WormGraph => {
                let events = data.worm_events(self.wormgraph_limit);
                let len =
                    crate::screens::wormgraph::filter_events(&events, &self.filter_query).len();
                if len == 0 {
                    self.wormgraph_selected = 0;
                } else if self.wormgraph_selected + 1 < len {
                    self.wormgraph_selected += 1;
                } else {
                    self.wormgraph_selected = len - 1;
                }
                self.wormgraph_table_state
                    .select((len > 0).then_some(self.wormgraph_selected));
            }
            Screen::Invariants => {
                let invariants = data.invariants();
                let len =
                    crate::screens::invariants::filter_invariants(&invariants, &self.filter_query)
                        .len();
                if len == 0 {
                    self.invariants_selected = 0;
                } else if self.invariants_selected + 1 < len {
                    self.invariants_selected += 1;
                } else {
                    self.invariants_selected = len - 1;
                }
                self.invariants_table_state
                    .select((len > 0).then_some(self.invariants_selected));
            }
            Screen::Artifacts => {
                let artifacts = data.artifacts();
                let len =
                    crate::screens::artifacts::filter_artifacts(&artifacts, &self.filter_query)
                        .len();
                if len == 0 {
                    self.artifacts_selected = 0;
                } else if self.artifacts_selected + 1 < len {
                    self.artifacts_selected += 1;
                } else {
                    self.artifacts_selected = len - 1;
                }
                self.artifacts_table_state
                    .select((len > 0).then_some(self.artifacts_selected));
            }
            Screen::Governance => {
                let proposals = data.governance_proposals();
                let len =
                    crate::screens::governance::filter_proposals(&proposals, &self.filter_query)
                        .len();
                if len == 0 {
                    self.governance_selected = 0;
                } else if self.governance_selected + 1 < len {
                    self.governance_selected += 1;
                } else {
                    self.governance_selected = len - 1;
                }
                self.governance_table_state
                    .select((len > 0).then_some(self.governance_selected));
            }
            Screen::UsfStudio => {
                self.usf.scroll_down(&self.filter_query);
                let len = self.usf.current_item_count(&self.filter_query);
                self.usf_table_state
                    .select((len > 0).then_some(self.usf.selected));
            }
            _ => {}
        }
    }

    pub fn scroll_up(&mut self) {
        match self.screen {
            Screen::WormGraph => {
                self.wormgraph_selected = self.wormgraph_selected.saturating_sub(1);
                self.wormgraph_table_state
                    .select(Some(self.wormgraph_selected));
            }
            Screen::Invariants => {
                self.invariants_selected = self.invariants_selected.saturating_sub(1);
                self.invariants_table_state
                    .select(Some(self.invariants_selected));
            }
            Screen::Artifacts => {
                self.artifacts_selected = self.artifacts_selected.saturating_sub(1);
                self.artifacts_table_state
                    .select(Some(self.artifacts_selected));
            }
            Screen::Governance => {
                self.governance_selected = self.governance_selected.saturating_sub(1);
                self.governance_table_state
                    .select(Some(self.governance_selected));
            }
            Screen::UsfStudio => {
                self.usf.scroll_up();
                self.usf_table_state.select(Some(self.usf.selected));
            }
            _ => {}
        }
    }

    pub fn toggle_detail(&mut self) {
        self.show_detail = !self.show_detail;
        self.detail_scroll = 0;
    }

    pub fn close_detail(&mut self) {
        self.show_detail = false;
        self.detail_scroll = 0;
        self.usf.active_modal = None;
        self.usf.agi.active_modal = None;
        self.usf.agi.close_command_palette();
    }

    pub fn scroll_detail_down(&mut self) {
        self.detail_scroll = self.detail_scroll.saturating_add(1);
    }

    pub fn scroll_detail_up(&mut self) {
        self.detail_scroll = self.detail_scroll.saturating_sub(1);
    }

    pub fn quit(&mut self) {
        self.should_quit = true;
    }
}
