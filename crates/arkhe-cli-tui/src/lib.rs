#![deny(unsafe_code)]

pub mod app;
pub mod components;
pub mod data;
pub mod demo;
pub mod launch;
pub mod runner;
pub mod runtime;
pub mod screens;
pub mod theme;

pub use app::{App, Focus, Screen};
pub use data::{
    ArkheStatus, ConnectionInfo, CostEstimate, DataSource, DataSourceMode, Gate, GlobalState,
    InferenceResult, Invariant, InvariantCategory, WormEvent, WormEventKind,
};
pub use demo::{DemoDataSource, DEMO_SIMULATOR_VERSION};
pub use launch::{resolve_launch_mode, CliArgs, LaunchMode};
pub use runtime::{RuntimeConfig, RuntimeDataSource};
pub use theme::Palette;
