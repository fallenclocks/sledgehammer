//! Consolidated integration test suite for `sledgehammer-mcp`.

#[path = "../common/mod.rs"]
mod common;

mod action_hunt;
mod activity;
mod ai_session;
mod autopilot;
mod canary;
mod directed;
mod evidence_tools;
mod explore_ui;
mod follow_plan;
mod game;
mod goals_mcp;
mod harvest;
mod harvest_run;
mod lead_prompt;
mod live_session;
mod live_tools;
mod mutation;
mod pieces;
mod read_screen;
mod recipe;
mod research;
mod stdio;
mod trace_tools;
mod triage;
mod verify_data;
mod verify_hook;
