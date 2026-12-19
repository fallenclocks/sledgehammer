//! Optional stdio observation. The client label is operator-supplied, not an identity.
use serde_json::Value;
use sledgehammer_discover::activity::{Client, Outcome, Publisher, Scope, Tool};
use sledgehammer_mcp::{assistant::Assistant, goals_server::GoalsServer, research::Research};
use std::process::ExitCode;

pub(super) fn research(args: &[String]) -> Result<ExitCode, String> {
    let (client, rest) = match args {
        [flag, label, tail @ ..] if flag == "--desktop-activity" => {
            let client = match label.as_str() {
                "codex" => Client::Codex,
                "claude" => Client::Claude,
                "antigravity" => Client::Antigravity,
                _ => return Err("Expected --desktop-activity codex|claude|antigravity".into()),
            };
            (Some(client), tail)
        }
        _ => (None, args),
    };
    let server = Research::open(rest)?;
    let scope = client.and_then(|label| Some((server.activity_scope()?, label)));
    Ok(observe(
        scope,
        |name| server.advertises(name).then_some(Tool::Research),
        |msg| server.handle(msg),
    ))
}

pub(super) fn assistant(server: Assistant) -> ExitCode {
    observe(
        server.desktop_activity(),
        |name| server.activity_tool(name),
        |msg| server.handle(msg),
    )
}

pub(super) fn goals(mut server: GoalsServer) -> ExitCode {
    let scope = server.desktop_activity();
    let advertised: std::collections::BTreeSet<String> = server
        .tools()
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|t| t["name"].as_str().map(str::to_owned))
        .collect();
    let code = observe(
        scope,
        |name| {
            advertised.contains(name).then_some(match name {
                "plan_live_check" => Tool::NextExperiment,
                "goal_brief" | "function_inspect" | "struct_slice" => Tool::ExplainEvidence,
                _ => Tool::Research,
            })
        },
        |msg| server.handle(msg),
    );
    // The client is gone: a live session still up is ended, not left running.
    server.shutdown_live();
    code
}

fn observe(
    mut pending: Option<(Scope, Client)>,
    classify: impl Fn(&str) -> Option<Tool>,
    mut handle: impl FnMut(&Value) -> Option<Value>,
) -> ExitCode {
    let mut publisher = None;
    super::serve(|msg| {
        let request = (pending.is_some() || publisher.is_some())
            && (msg["id"].is_string() || msg["id"].is_i64() || msg["id"].is_u64());
        let tool = if request && msg["method"] == "tools/call" {
            msg["params"]["name"].as_str().and_then(&classify)
        } else {
            None
        };
        if request && (msg["method"] == "initialize" || tool.is_some()) {
            if let Some((scope, client)) = &pending {
                publisher = Publisher::start(scope.clone(), *client);
                // A diagnostic must correlate with its initialize response.
                if publisher.is_some() || *client == Client::LocalCheck {
                    pending = None;
                }
            }
        }
        let active = publisher.as_ref().zip(tool);
        if let Some((session, tool)) = active {
            session.begin(tool);
        }
        let mut reply = handle(msg);
        if request
            && msg["method"] == "initialize"
            && matches!(outcome(reply.as_ref()), Outcome::Succeeded)
        {
            if let (Some(response), Some(id)) = (
                reply.as_mut(),
                publisher.as_ref().and_then(Publisher::local_check_id),
            ) {
                response["result"]["_meta"]["sledgehammerActivityId"] = Value::String(id);
            }
        }
        if let Some((session, _)) = active {
            session.finish(outcome(reply.as_ref()));
        }
        reply.into_iter().collect()
    })
}

fn outcome(reply: Option<&Value>) -> Outcome {
    if reply.is_some_and(|r| {
        r.get("error").is_none() && r.get("result").is_some() && r["result"]["isError"] != true
    }) {
        Outcome::Succeeded
    } else {
        Outcome::Refused
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn protocol_and_tool_errors_are_refusals() {
        for reply in [
            json!({"error":{"code":-32601}}),
            json!({"result":{"isError":true}}),
        ] {
            assert!(matches!(outcome(Some(&reply)), Outcome::Refused));
        }
        assert!(matches!(
            outcome(Some(&json!({"result":{}}))),
            Outcome::Succeeded
        ));
    }
}
