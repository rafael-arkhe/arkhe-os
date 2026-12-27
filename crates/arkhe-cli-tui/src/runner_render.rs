use ratatui::Frame;

use crate::app::{App, Screen};
use crate::data::{DataSource, TelemetryCapabilities};
use crate::screens;

pub fn draw(
    frame: &mut Frame<'_>,
    app: &mut App,
    infer_state: &screens::InferState,
    data: &dyn DataSource,
) {
    crate::runner::draw_impl(frame, app, infer_state, data);
}

pub fn draw_with_locale(
    frame: &mut Frame<'_>,
    app: &mut App,
    infer_state: &screens::InferState,
    data: &dyn DataSource,
    locale: arkhe_l10n::Locale,
) {
    crate::runner::draw_with_locale_impl(frame, app, infer_state, data, locale);
}

pub fn status_bar_hints(screen: Screen) -> String {
    crate::runner::status_bar_hints_impl(screen)
}

pub fn status_bar_hints_for(screen: Screen, locale: arkhe_l10n::Locale) -> String {
    crate::runner::status_bar_hints_for_impl(screen, locale)
}

pub fn status_bar_hints_for_context(
    app: &App,
    caps: TelemetryCapabilities,
    infer_state: &screens::InferState,
    locale: arkhe_l10n::Locale,
) -> String {
    crate::runner::status_bar_hints_for_context_impl(app, caps, infer_state, locale)
}
