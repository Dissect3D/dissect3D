//! CLI command entry point, local config orchestration and stable presentation.
#![forbid(unsafe_code)]

mod args;
mod commands;
mod config;
mod connection;
mod output;
mod qualification_admission;
mod submissions;

#[doc(hidden)]
pub use commands::updates::UpdateCheckRuntime;
#[doc(hidden)]
pub use qualification_admission::run_qualification_admission;

#[doc(hidden)]
pub fn run_update_check_for_test(
    config_path: &std::path::Path,
    force: bool,
    runtime: &UpdateCheckRuntime,
) -> (i32, serde_json::Value) {
    match commands::updates::check_updates_with_runtime(config_path, force, runtime) {
        Ok(data) => (0, data),
        Err(error) => (
            error.exit_code,
            serde_json::json!({
                "category": error.category,
                "message": error.message,
            }),
        ),
    }
}

#[cfg(test)]
mod output_fault_tests;

use std::time::Duration;

use args::{
    Cli, Command, ConfigCommand, JobsCommand, ModelsCommand, OperationsCommand, ResultsCommand,
    RuntimesCommand, StorageCommand, StorageInputsCommand, TasksCommand,
};
use clap::{CommandFactory, FromArgMatches, error::ErrorKind};
use config::{ConfigEnvironment, ConfigFile, ConfigProblem, resolve_config};
use output::{CLI_OUTPUT_VERSION, CommandOutcome, ErrorInfo, render};

const CLI_VERSION: &str = env!("CARGO_PKG_VERSION");

fn parse_with_input_order<I, T>(raw_args: I) -> Result<Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let matches = Cli::command().try_get_matches_from(raw_args)?;
    let mut cli = Cli::from_arg_matches(&matches)?;
    let (definition, definition_matches) = match cli.command.as_mut() {
        Some(Command::Run(args)) => (&mut args.definition, matches.subcommand_matches("run")),
        Some(Command::Jobs {
            command: JobsCommand::Submit(args),
        }) => (
            args.as_mut(),
            matches
                .subcommand_matches("jobs")
                .and_then(|jobs| jobs.subcommand_matches("submit")),
        ),
        _ => return Ok(cli),
    };
    if let Some(matches) = definition_matches {
        definition.input_positions = matches.indices_of("input").into_iter().flatten().collect();
        definition.typed_input_positions = matches
            .indices_of("typed_input")
            .into_iter()
            .flatten()
            .collect();
    }
    Ok(cli)
}

/// Parse process arguments, resolve local configuration, and dispatch a local
/// or engine-connected command. Write the requested output and return the
/// command's exit status, including usage and operational failures.
pub fn run() -> i32 {
    commands::version_warning::reset();
    commands::updates::reset_observed_update();
    let raw_args = std::env::args_os().collect::<Vec<_>>();
    let explicit_json = raw_args.iter().any(|arg| arg == "--json");
    let environment = ConfigEnvironment::capture();
    let requested_json = explicit_json || environment.output_is_json();

    let cli = match parse_with_input_order(&raw_args) {
        Ok(cli) => cli,
        Err(error) if error.kind() == ErrorKind::DisplayHelp => {
            print!("{error}");
            return 0;
        }
        Err(error) if error.kind() == ErrorKind::DisplayVersion => {
            println!("dissect3d {CLI_VERSION}");
            return 0;
        }
        Err(error) => {
            let outcome = CommandOutcome::failure(
                "cli",
                ErrorInfo::new("usage_error", "Invalid command or arguments"),
            );
            if requested_json {
                render(&outcome, true);
                eprintln!("Invalid command or arguments");
            } else {
                eprintln!("{}", error.render().to_string().trim());
            }
            return 2;
        }
    };

    if cli.version {
        if environment.version_output_is_json(cli.json) {
            render(
                &CommandOutcome::success(
                    "version",
                    serde_json::json!({
                        "cli_version": CLI_VERSION,
                        "cli_output_version": CLI_OUTPUT_VERSION
                    }),
                ),
                true,
            );
        } else {
            println!("dissect3d {CLI_VERSION}");
        }
        return 0;
    }

    let (config_path, explicitly_selected) = environment.selected_config_path();
    #[cfg(windows)]
    let config_path = if config_path.is_absolute() {
        std::fs::canonicalize(&config_path).unwrap_or_else(|_| {
            // Win32 final-component aliases must select the same sibling lock.
            let mut path = config_path.clone();
            if let Some(name) = config_path.file_name().and_then(|name| name.to_str()) {
                path.set_file_name(name.trim_end_matches([' ', '.']));
            }
            path
        })
    } else {
        config_path
    };
    if !config_path.is_absolute() {
        let outcome = CommandOutcome::failure(
            "config",
            ErrorInfo::new("usage_error", "Configuration path must be absolute"),
        );
        if cli.json || requested_json {
            render(&outcome, true);
        } else {
            eprintln!("Configuration path must be absolute");
        }
        return 2;
    }
    let allow_create = matches!(
        &cli.command,
        Some(Command::Config {
            command: ConfigCommand::Set { .. }
        })
    );
    let loaded = ConfigFile::load(&config_path, explicitly_selected, allow_create);
    // Resolve the profile once for both the preflight receipt and the live
    // request. Config and update preferences always use the actual file.
    let settings_path = config_path;
    let config_path = match &cli.command {
        Some(
            Command::Config { .. }
            | Command::Engine {
                // Startup only probes readiness and uses the shared update settings.
                command: args::EngineCommand::CheckUpdates { .. } | args::EngineCommand::Start,
            },
        )
        | None => settings_path.clone(),
        _ => loaded
            .as_ref()
            .ok()
            .and_then(|config| commands::data_root(config, &settings_path))
            .map(|root| connection::Profile::state_key(&settings_path, &root))
            .unwrap_or_else(|| settings_path.clone()),
    };
    if let Some(exit_code) = preflight_command(
        cli.command.as_ref(),
        &config_path,
        cli.json || requested_json,
        cli.non_interactive,
    ) {
        return exit_code;
    }
    let config = match loaded {
        Ok(config) => config,
        Err(problem) => {
            let json_output = cli.json || requested_json;
            let outcome = CommandOutcome::failure(
                "config",
                ErrorInfo::new("usage_error", problem.safe_message()),
            );
            if json_output {
                render(&outcome, true);
            } else {
                eprintln!("{}", problem.safe_message());
            }
            return 2;
        }
    };

    let preferences = match resolve_config(&config, &cli, &environment) {
        Ok(preferences) => preferences,
        Err(problem) => {
            let json_output = cli.json || requested_json;
            let outcome = CommandOutcome::failure(
                "config",
                ErrorInfo::new("usage_error", problem.safe_message()),
            );
            if json_output {
                render(&outcome, true);
            } else {
                eprintln!("{}", problem.safe_message());
            }
            return 2;
        }
    };
    let json_output = cli.json || preferences.output.value == "json";
    let client_limits = dissect3d_api::ClientLimits {
        connect_timeout: Duration::from_millis(
            preferences
                .numeric("connect_timeout_ms")
                .unwrap_or(dissect3d_api::DEFAULT_CONNECT_TIMEOUT_MS),
        ),
        request_timeout: Duration::from_millis(
            preferences
                .numeric("read_timeout_ms")
                .unwrap_or(dissect3d_api::DEFAULT_READ_TIMEOUT_MS),
        ),
        read_attempts: preferences.numeric("read_attempts").unwrap_or(1) as u8,
        ..Default::default()
    };

    let hint_eligible = hint_eligible(cli.command.as_ref());

    let exit_code = match cli.command {
        Some(Command::Config { command }) => {
            match run_config(command, &config, &preferences, &settings_path) {
                Ok(data) => {
                    render(&CommandOutcome::success("config", data), json_output);
                    0
                }
                Err(problem) => {
                    let outcome = CommandOutcome::failure(
                        "config",
                        ErrorInfo::new("usage_error", problem.safe_message()),
                    );
                    if json_output {
                        render(&outcome, true);
                    } else {
                        eprintln!("{}", problem.safe_message());
                    }
                    2
                }
            }
        }
        Some(Command::Engine { command }) => {
            let command_name = match &command {
                args::EngineCommand::CheckUpdates { .. } => "engine check-updates",
                _ => "engine",
            };
            let show_summary = !json_output
                && matches!(
                    command,
                    args::EngineCommand::Info | args::EngineCommand::Status
                );
            let result = commands::engine(
                command,
                &config,
                &config_path,
                preferences.numeric("start_timeout_ms").unwrap_or(15_000),
                preferences.numeric("stop_timeout_ms").unwrap_or(15_000),
                client_limits,
            );
            let summary = if show_summary {
                result.as_ref().ok().and_then(output::engine_summary)
            } else {
                None
            };
            run_connected_command_with_summary(command_name, result, json_output, summary)
        }
        Some(Command::Auth { command }) => {
            let name = match &command {
                args::AuthCommand::Setup { .. } => "auth setup",
                args::AuthCommand::Authorize { .. } => "auth authorize",
                args::AuthCommand::Status => "auth status",
                args::AuthCommand::Connection { .. } => "auth connection",
                args::AuthCommand::VerifyTrust { .. } => "auth verify-trust",
                args::AuthCommand::Revoke => "auth revoke",
            };
            let handoff = matches!(command, args::AuthCommand::Connection { .. });
            let result = if handoff && !explicitly_selected {
                Err(commands::CommandError {
                    category: "usage_error",
                    message: "Set DISSECT3D_CONFIG_FILE to an enrolled application profile",
                    exit_code: 2,
                    context: None,
                })
            } else {
                commands::auth(command, &config, &config_path, client_limits)
            };
            if handoff && result.is_ok() {
                0
            } else {
                run_connected_command(name, result, json_output)
            }
        }
        Some(Command::Models {
            command: ModelsCommand::Prepare(args),
        }) => {
            let args = *args;
            run_connected_command(
                "models prepare",
                commands::preparation::run_preparation(
                    commands::preparation::PreparationRequest {
                        kind: dissect3d_api::PreparationOperationKind::ModelsPrepare,
                        target: dissect3d_api::PreparationTarget::Model {
                            selector: args.selector,
                            runtime_selector: args.runtime,
                            variant: args.variant,
                        },
                        run: args.run,
                        license: commands::preparation::LicenseChoice::new(
                            args.accept_license,
                            !cli.non_interactive
                                && !json_output
                                && !args.credentials.acquisition_credentials_stdin,
                        ),
                        credentials: Some(args.credentials),
                    },
                    &config,
                    &config_path,
                    client_limits,
                ),
                json_output,
            )
        }
        Some(Command::Models {
            command: ModelsCommand::Verify(args),
        }) => {
            let args = *args;
            run_connected_command(
                "models verify",
                commands::preparation::run_preparation(
                    commands::preparation::PreparationRequest {
                        kind: dissect3d_api::PreparationOperationKind::ModelsVerify,
                        target: dissect3d_api::PreparationTarget::Model {
                            selector: args.selector,
                            runtime_selector: args.runtime,
                            variant: args.variant,
                        },
                        run: args.run,
                        credentials: None,
                        license: commands::preparation::LicenseChoice::Decline,
                    },
                    &config,
                    &config_path,
                    client_limits,
                ),
                json_output,
            )
        }
        Some(Command::Runtimes {
            command: RuntimesCommand::Prepare(args),
        }) => {
            let args = *args;
            run_connected_command(
                "runtimes prepare",
                commands::preparation::run_preparation(
                    commands::preparation::PreparationRequest {
                        kind: dissect3d_api::PreparationOperationKind::RuntimesPrepare,
                        target: dissect3d_api::PreparationTarget::Runtime {
                            selector: args.selector,
                        },
                        run: args.run,
                        license: commands::preparation::LicenseChoice::new(
                            args.accept_license,
                            !cli.non_interactive
                                && !json_output
                                && !args.credentials.acquisition_credentials_stdin,
                        ),
                        credentials: Some(args.credentials),
                    },
                    &config,
                    &config_path,
                    client_limits,
                ),
                json_output,
            )
        }
        Some(Command::Runtimes {
            command: RuntimesCommand::Verify(args),
        }) => {
            let args = *args;
            run_connected_command(
                "runtimes verify",
                commands::preparation::run_preparation(
                    commands::preparation::PreparationRequest {
                        kind: dissect3d_api::PreparationOperationKind::RuntimesVerify,
                        target: dissect3d_api::PreparationTarget::Runtime {
                            selector: args.selector,
                        },
                        run: args.run,
                        credentials: None,
                        license: commands::preparation::LicenseChoice::Decline,
                    },
                    &config,
                    &config_path,
                    client_limits,
                ),
                json_output,
            )
        }
        Some(Command::Operations { command }) => match command {
            OperationsCommand::List {
                kind,
                state,
                limit,
                cursor,
            } => run_connected_command(
                "operations list",
                commands::preparation::operations_list(
                    kind,
                    state,
                    limit,
                    cursor,
                    &config,
                    &config_path,
                    client_limits,
                ),
                json_output,
            ),
            OperationsCommand::Show { operation_id } => run_connected_command(
                "operations show",
                commands::preparation::operations_show(
                    &operation_id,
                    &config,
                    &config_path,
                    client_limits,
                ),
                json_output,
            ),
            OperationsCommand::Watch {
                operation_id,
                observe_timeout_ms,
            } => run_connected_command(
                "operations watch",
                commands::preparation::operations_watch(
                    &operation_id,
                    observe_timeout_ms.as_deref(),
                    &config,
                    &config_path,
                    client_limits,
                ),
                json_output,
            ),
        },
        Some(Command::Models {
            command: ModelsCommand::Unload { selector, all },
        }) => run_connected_command(
            "models unload",
            commands::resources::unload_models(selector, all, &config, &config_path, client_limits),
            json_output,
        ),
        Some(Command::Models {
            command: ModelsCommand::Remove(args),
        }) => run_connected_command(
            "models remove",
            commands::maintenance::run(&config, &settings_path, "model", &args.id, args.yes),
            json_output,
        ),
        Some(Command::Models { command }) => {
            let name = match &command {
                ModelsCommand::List { .. } => "models list",
                ModelsCommand::Show { .. } => "models show",
                ModelsCommand::Loaded { .. } => "models loaded",
                ModelsCommand::Unload { .. } => "models unload",
                ModelsCommand::Prepare(_) => "models prepare",
                ModelsCommand::Verify(_) => "models verify",
                ModelsCommand::Update(_) => "models update",
                ModelsCommand::Repair(_) => "models repair",
                ModelsCommand::Remove(_) => "models remove",
            };
            run_discovery_command(
                name,
                commands::discovery::models(command, &config, &config_path, client_limits),
                json_output,
            )
        }
        Some(Command::Runtimes {
            command: RuntimesCommand::Remove(args),
        }) => run_connected_command(
            "runtimes remove",
            commands::maintenance::run(&config, &settings_path, "runtime", &args.id, args.yes),
            json_output,
        ),
        Some(Command::Runtimes { command }) => {
            let name = match &command {
                RuntimesCommand::List { .. } => "runtimes list",
                RuntimesCommand::Show { .. } => "runtimes show",
                RuntimesCommand::Prepare(_) => "runtimes prepare",
                RuntimesCommand::Verify(_) => "runtimes verify",
                RuntimesCommand::Update(_) => "runtimes update",
                RuntimesCommand::Repair(_) => "runtimes repair",
                RuntimesCommand::Remove(_) => "runtimes remove",
            };
            run_discovery_command(
                name,
                commands::discovery::runtimes(command, &config, &config_path, client_limits),
                json_output,
            )
        }
        Some(Command::Tasks { command }) => {
            let name = match &command {
                TasksCommand::List { .. } => "tasks list",
                TasksCommand::Show { .. } => "tasks show",
            };
            run_discovery_command(
                name,
                commands::discovery::tasks(command, &config, &config_path, client_limits),
                json_output,
            )
        }
        Some(Command::Jobs {
            command: JobsCommand::Submit(args),
        }) => run_connected_command(
            "jobs submit",
            commands::execution::submit::submit_or_stage3(
                *args,
                &config,
                &config_path,
                client_limits,
            ),
            json_output,
        ),
        Some(Command::Run(args)) if args.detach => run_connected_command(
            "run",
            commands::execution::submit::submit_or_stage3(
                args.definition,
                &config,
                &config_path,
                client_limits,
            ),
            json_output,
        ),
        Some(Command::Jobs {
            command:
                JobsCommand::Recover {
                    sub_id,
                    from_profile,
                },
        }) => run_connected_command(
            "jobs recover",
            match from_profile {
                Some(source) => commands::owner_recovery::recover(
                    &sub_id,
                    &source,
                    &config,
                    &config_path,
                    client_limits,
                ),
                None => commands::execution::submit::recover_any(
                    &sub_id,
                    &config,
                    &config_path,
                    client_limits,
                ),
            },
            json_output,
        ),
        Some(Command::Jobs {
            command: JobsCommand::Observation { job_id },
        }) => {
            let name = "jobs observation";
            match commands::jobs::observation(job_id, &config, &config_path, client_limits) {
                Ok(outcome) => {
                    if output::render_checked(&outcome, json_output).is_ok() {
                        0
                    } else {
                        19
                    }
                }
                Err(error) => {
                    run_connected_command::<serde_json::Value>(name, Err(error), json_output)
                }
            }
        }
        Some(Command::Jobs {
            command: command @ (JobsCommand::List { .. } | JobsCommand::Show { .. }),
        }) => {
            let name = if matches!(&command, JobsCommand::List { .. }) {
                "jobs list"
            } else {
                "jobs show"
            };
            match commands::jobs::inspect(command, &config, &config_path, client_limits) {
                Ok(raw) => {
                    if output::render_checked(&CommandOutcome::success_raw(name, raw), json_output)
                        .is_ok()
                    {
                        0
                    } else {
                        19
                    }
                }
                Err(error) => {
                    run_connected_command::<serde_json::Value>(name, Err(error), json_output)
                }
            }
        }
        Some(Command::Jobs {
            command:
                JobsCommand::Watch {
                    job_id,
                    observe_timeout_ms,
                },
        }) => run_observe_command(
            "jobs watch",
            commands::job_outcome::Promise::Watch,
            commands::observe::run_observe(
                job_id,
                observe_timeout_ms,
                &config,
                &config_path,
                client_limits,
            ),
            json_output,
        ),
        Some(Command::Jobs {
            command:
                JobsCommand::Wait {
                    job_id,
                    observe_timeout_ms,
                },
        }) => run_observe_command(
            "jobs wait",
            commands::job_outcome::Promise::Wait,
            commands::observe::run_observe(
                job_id,
                observe_timeout_ms,
                &config,
                &config_path,
                client_limits,
            ),
            json_output,
        ),
        Some(Command::Jobs {
            command: JobsCommand::Cancel { job_id },
        }) => run_connected_command(
            "jobs cancel",
            commands::job_control::cancel(job_id, &config, &config_path, client_limits),
            json_output,
        ),
        Some(Command::Jobs {
            command:
                JobsCommand::Retry {
                    job_id,
                    idempotency_key,
                },
        }) => run_connected_command(
            "jobs retry",
            commands::job_control::retry(
                job_id,
                idempotency_key,
                &config,
                &config_path,
                client_limits,
            ),
            json_output,
        ),
        Some(Command::Results { command }) => match command {
            ResultsCommand::Delete(args) => run_connected_command(
                "results delete",
                commands::storage_delete::delete_result(
                    args,
                    cli.non_interactive,
                    &config,
                    &config_path,
                    client_limits,
                ),
                json_output,
            ),
            ResultsCommand::List { limit, cursor } => {
                match commands::results::list(limit, cursor, &config, &config_path, client_limits) {
                    Ok(raw) => {
                        if output::render_checked(
                            &CommandOutcome::success_raw("results list", raw),
                            json_output,
                        )
                        .is_ok()
                        {
                            0
                        } else {
                            19
                        }
                    }
                    Err(error) => run_connected_command::<serde_json::Value>(
                        "results list",
                        Err(error),
                        json_output,
                    ),
                }
            }
            ResultsCommand::Show { result_id } => {
                match commands::results::show(result_id, &config, &config_path, client_limits) {
                    Ok(shown) => {
                        if output::render_checked(
                            &output::result_show(shown, json_output),
                            json_output,
                        )
                        .is_ok()
                        {
                            0
                        } else {
                            19
                        }
                    }
                    Err(error) => run_connected_command::<serde_json::Value>(
                        "results show",
                        Err(error),
                        json_output,
                    ),
                }
            }
            ResultsCommand::Download { result_id, output } => {
                match commands::results::download(
                    result_id,
                    output,
                    &config,
                    &config_path,
                    client_limits,
                ) {
                    Ok(report) => {
                        let raw = match serde_json::value::to_raw_value(&report) {
                            Ok(raw) => raw,
                            Err(_) => return 16,
                        };
                        if output::render_checked(
                            &CommandOutcome::success_raw("results download", raw),
                            json_output,
                        )
                        .is_err()
                        {
                            eprintln!(
                                "local_output_write_failed: downloaded result {} (job {}) with {} saved file(s), but stdout could not be written",
                                report.result_id,
                                report.job_id,
                                report.files.len()
                            );
                            return 16;
                        }
                        0
                    }
                    Err(error) => run_connected_command::<serde_json::Value>(
                        "results download",
                        Err(error),
                        json_output,
                    ),
                }
            }
        },
        Some(Command::Storage {
            command:
                StorageCommand::Inputs {
                    command: StorageInputsCommand::Delete(args),
                },
        }) => run_connected_command(
            "storage inputs delete",
            commands::storage_delete::delete_input(
                args,
                cli.non_interactive,
                &config,
                &config_path,
                client_limits,
            ),
            json_output,
        ),
        Some(Command::Storage {
            command: StorageCommand::Retention { days, keep, yes },
        }) => {
            let policy = days
                .map(|d| d.to_string())
                .unwrap_or_else(|| if keep { "keep" } else { "show" }.to_owned());
            run_connected_command(
                "storage retention",
                commands::maintenance::run(&config, &settings_path, "retention", &policy, yes),
                json_output,
            )
        }
        Some(Command::Storage {
            command: StorageCommand::Show,
        }) => match commands::results::storage_show(&config, &config_path, client_limits) {
            Ok(success) => {
                if output::render_checked(
                    &CommandOutcome::success_raw("storage show", success.data)
                        .with_warnings(success.warnings),
                    json_output,
                )
                .is_ok()
                {
                    0
                } else {
                    19
                }
            }
            Err(error) => {
                run_connected_command::<serde_json::Value>("storage show", Err(error), json_output)
            }
        },
        Some(Command::Run(args)) => {
            match commands::foreground::run_foreground(
                *args,
                cli.non_interactive,
                &config,
                &config_path,
                client_limits,
            ) {
                Ok(result) => {
                    if output::render_checked(&result.outcome, json_output).is_err()
                        && result.exit_code == 0
                    {
                        return 19;
                    }
                    result.exit_code
                }
                Err(error) => {
                    run_connected_command::<serde_json::Value>("run", Err(error), json_output)
                }
            }
        }
        None => {
            let outcome = CommandOutcome::failure(
                "cli",
                ErrorInfo::new("usage_error", "A command is required"),
            );
            render(&outcome, json_output);
            2
        }
    };
    commands::updates::maybe_emit_tty_hint(
        &settings_path,
        json_output,
        cli.non_interactive,
        hint_eligible,
    );
    exit_code
}

fn preflight_command(
    command: Option<&Command>,
    config_path: &std::path::Path,
    json: bool,
    non_interactive: bool,
) -> Option<i32> {
    let failure = |name: &str, category: &'static str, message: &'static str, exit_code: i32| {
        let outcome = CommandOutcome::failure_with_context(
            name,
            ErrorInfo::new(category, message),
            Some(serde_json::Value::Bool(false)),
            None,
            None,
        );
        render(&outcome, json);
        exit_code
    };
    match command {
        // Return the unavailable-operation error before a configuration error can mask it.
        Some(Command::Models {
            command: command @ (ModelsCommand::Update(_) | ModelsCommand::Repair(_)),
        }) => {
            let name = match command {
                ModelsCommand::Update(_) => "models update",
                _ => "models repair",
            };
            let error = commands::preparation::deferred_lifecycle();
            Some(failure(
                name,
                error.category,
                error.message,
                error.exit_code,
            ))
        }
        Some(Command::Runtimes {
            command: command @ (RuntimesCommand::Update(_) | RuntimesCommand::Repair(_)),
        }) => {
            let name = match command {
                RuntimesCommand::Update(_) => "runtimes update",
                _ => "runtimes repair",
            };
            let error = commands::preparation::deferred_lifecycle();
            Some(failure(
                name,
                error.category,
                error.message,
                error.exit_code,
            ))
        }
        Some(Command::Run(args)) => {
            if args.prepare
                && let Err(error) = commands::preparation::require_network_consent(
                    args.allow_network_prepare,
                    non_interactive,
                )
            {
                return Some(failure(
                    "run",
                    error.category,
                    error.message,
                    error.exit_code,
                ));
            }
            if let Some(raw) = args.observe_timeout_ms.as_deref()
                && let Err(error) = commands::observe::ObserveTimeout::parse(raw)
            {
                return Some(failure(
                    "run",
                    error.category,
                    error.message,
                    error.exit_code,
                ));
            }
            if let Some(code) =
                commands::execution::preflight_definition("run", &args.definition, json)
            {
                return Some(code);
            }
            None
        }
        Some(Command::Jobs {
            command:
                JobsCommand::Recover {
                    sub_id,
                    from_profile,
                },
        }) => {
            let Ok(id) = dissect3d_api::SubmissionId::parse(sub_id.clone()) else {
                return Some(failure(
                    "jobs recover",
                    "usage_error",
                    "Submission ID is invalid.",
                    2,
                ));
            };
            if let Some(source) = from_profile {
                if !source.is_absolute() {
                    return Some(failure(
                        "jobs recover",
                        "usage_error",
                        "Original profile path must be absolute",
                        2,
                    ));
                }
                return None;
            }
            let result = (|| {
                let profile = submissions::SubmissionRecords::open_existing(config_path)?;
                let records = submissions::SubmissionRecords::lock(&profile)?;
                records.load_any(&id)
            })();
            match result {
                Err(error) => {
                    let error = commands::submission::record_error(error);
                    Some(failure(
                        "jobs recover",
                        error.category,
                        error.message,
                        error.exit_code,
                    ))
                }
                Ok(_) => None,
            }
        }
        Some(Command::Jobs {
            command: JobsCommand::Submit(args),
        }) => commands::execution::preflight_definition("jobs submit", args, json),
        Some(Command::Jobs {
            command: JobsCommand::List { .. } | JobsCommand::Show { .. },
        }) => None,
        Some(Command::Jobs {
            command: JobsCommand::Observation { job_id },
        }) => {
            if dissect3d_api::JobId::parse(job_id.clone()).is_err() {
                return Some(failure(
                    "jobs observation",
                    "usage_error",
                    "Job ID is invalid",
                    2,
                ));
            }
            None
        }
        Some(Command::Jobs {
            command:
                JobsCommand::Watch {
                    job_id,
                    observe_timeout_ms,
                },
        }) => preflight_observe("jobs watch", job_id, observe_timeout_ms.as_deref(), json),
        Some(Command::Jobs {
            command:
                JobsCommand::Wait {
                    job_id,
                    observe_timeout_ms,
                },
        }) => preflight_observe("jobs wait", job_id, observe_timeout_ms.as_deref(), json),
        Some(Command::Jobs {
            command: JobsCommand::Cancel { job_id },
        }) => {
            if dissect3d_api::JobId::parse(job_id.clone()).is_err() {
                return Some(failure(
                    "jobs cancel",
                    "usage_error",
                    "Job ID is invalid",
                    2,
                ));
            }
            None
        }
        Some(Command::Jobs {
            command:
                JobsCommand::Retry {
                    job_id,
                    idempotency_key,
                },
        }) => {
            if dissect3d_api::JobId::parse(job_id.clone()).is_err() {
                return Some(failure("jobs retry", "usage_error", "Job ID is invalid", 2));
            }
            if let Some(key) = idempotency_key
                && dissect3d_api::IdempotencyKey::parse(key).is_err()
            {
                return Some(failure(
                    "jobs retry",
                    "usage_error",
                    "Idempotency key is invalid",
                    2,
                ));
            }
            None
        }
        _ => None,
    }
}

fn preflight_observe(
    command: &str,
    job_id: &str,
    observe_timeout_ms: Option<&str>,
    json: bool,
) -> Option<i32> {
    if dissect3d_api::JobId::parse(job_id.to_owned()).is_err() {
        let outcome = CommandOutcome::failure_with_context(
            command,
            ErrorInfo::new("usage_error", "Job ID is invalid"),
            Some(serde_json::Value::Bool(false)),
            None,
            None,
        );
        render(&outcome, json);
        return Some(2);
    }
    if let Some(raw) = observe_timeout_ms
        && let Err(error) = commands::observe::ObserveTimeout::parse(raw)
    {
        let outcome = CommandOutcome::failure_with_context(
            command,
            ErrorInfo::new(error.category, error.message),
            Some(serde_json::Value::Bool(false)),
            None,
            None,
        );
        render(&outcome, json);
        return Some(error.exit_code);
    }
    None
}

fn run_observe_command(
    command: &str,
    promise: commands::job_outcome::Promise,
    result: Result<commands::observe::ObserveEnd, commands::CommandError>,
    json_output: bool,
) -> i32 {
    match result {
        Ok(end) => {
            let code = commands::job_outcome::exit_code(promise, &end);
            let outcome = commands::job_outcome::render_outcome(command, promise, &end);
            if output::render_checked(&outcome, json_output).is_err() && code == 0 {
                return 19;
            }
            code
        }
        Err(error) => run_connected_command::<serde_json::Value>(command, Err(error), json_output),
    }
}

fn run_connected_command<T: serde::Serialize>(
    command: &str,
    result: Result<T, commands::CommandError>,
    json_output: bool,
) -> i32 {
    run_connected_command_with_summary(command, result, json_output, None)
}

fn run_connected_command_with_summary<T: serde::Serialize>(
    command: &str,
    result: Result<T, commands::CommandError>,
    json_output: bool,
    summary: Option<String>,
) -> i32 {
    match result {
        Ok(data) => {
            let raw = match serde_json::value::to_raw_value(&data) {
                Ok(raw) => raw,
                Err(_) => return 19,
            };
            #[derive(serde::Deserialize, Default)]
            struct Metadata {
                accepted: Option<bool>,
                sub_id: Option<String>,
            }
            let metadata: Metadata = serde_json::from_str(raw.get()).unwrap_or_default();
            let outcome = CommandOutcome::success_raw(command, raw).with_human_summary(summary);
            if output::render_checked(&outcome, json_output).is_err() {
                if metadata.accepted == Some(true) {
                    output::write_stderr_line(&format!(
                        "The job was accepted; output could not be written. Recovery identity: {}",
                        metadata.sub_id.as_deref().unwrap_or("unknown")
                    ));
                }
                return 19;
            }
            0
        }
        Err(error) => {
            let context = error.context.unwrap_or_default();
            let outcome = CommandOutcome::failure_with_context(
                command,
                ErrorInfo::new(error.category, error.message),
                context.accepted,
                context.operation_id,
                context.data,
            )
            .with_raw_data(context.raw_data)
            .with_warnings(context.warnings);
            let outcome = match context.observation {
                Some(observation) => outcome.with_observation(observation),
                None => outcome,
            };
            render(&outcome, json_output);
            error.exit_code
        }
    }
}

fn run_discovery_command(
    command: &str,
    result: Result<commands::discovery::Success, commands::CommandError>,
    json_output: bool,
) -> i32 {
    match result {
        Ok(success) => {
            render(
                &CommandOutcome::success_raw(success.command, success.data)
                    .with_warnings(success.warnings),
                json_output,
            );
            0
        }
        Err(error) => {
            let context = error.context.unwrap_or_default();
            let outcome = CommandOutcome::failure_with_context(
                command,
                ErrorInfo::new(error.category, error.message),
                context.accepted,
                context.operation_id,
                context.data,
            )
            .with_raw_data(context.raw_data);
            render(&outcome, json_output);
            error.exit_code
        }
    }
}

fn run_config(
    command: ConfigCommand,
    config: &ConfigFile,
    preferences: &config::EffectivePreferences,
    path: &std::path::Path,
) -> Result<serde_json::Value, ConfigProblem> {
    let env_disabled = commands::updates::no_update_check_env_active();
    match command {
        ConfigCommand::Show => {
            let update_prefs = commands::updates::effective_update_preferences(path, env_disabled)?;
            let mut effective = preferences.as_json();
            if let Some(map) = effective.as_object_mut() {
                for (key, value, source) in update_prefs {
                    map.insert(
                        key,
                        serde_json::json!({
                            "value": value,
                            "source": source.as_str(),
                        }),
                    );
                }
            }
            Ok(serde_json::json!({
                "effective": effective,
                "connection": config.connection_json(),
            }))
        }
        ConfigCommand::Get { key } => {
            if commands::updates::is_update_preference_key(&key) {
                let update_prefs =
                    commands::updates::effective_update_preferences(path, env_disabled)?;
                let (_, value, source) = update_prefs
                    .into_iter()
                    .find(|(k, _, _)| k == &key)
                    .ok_or(ConfigProblem::UnknownKey)?;
                return Ok(serde_json::json!({
                    "key": key,
                    "value": value,
                    "source": source.as_str(),
                }));
            }
            commands::updates::load_preferences(path)?;
            let (value, source) = config.get_value(&key, preferences)?;
            Ok(serde_json::json!({"key": key, "value": value, "source": source.as_str()}))
        }
        ConfigCommand::Set { key, value } => {
            let _lock = config::lock_mutation(path)?;
            if commands::updates::is_update_preference_key(&key) {
                let stored = commands::updates::set_update_preference(path, &key, &value)?;
                return Ok(serde_json::json!({"key": key, "value": stored}));
            }
            commands::updates::load_preferences(path)?;
            let latest = ConfigFile::load(path, false, true)?;
            let updated = latest.with_override(&key, &value)?;
            updated.save(path)?;
            Ok(serde_json::json!({"key": key, "value": updated.stored_value(&key)?}))
        }
        ConfigCommand::Unset { key } => {
            let _lock = config::lock_mutation(path)?;
            if commands::updates::is_update_preference_key(&key) {
                commands::updates::unset_update_preference(path, &key)?;
                return Ok(serde_json::json!({"key": key, "removed": true}));
            }
            commands::updates::load_preferences(path)?;
            let latest = ConfigFile::load(path, false, false)?;
            let updated = latest.without_override(&key)?;
            updated.save(path)?;
            Ok(serde_json::json!({"key": key, "removed": true}))
        }
    }
}

fn hint_eligible(command: Option<&Command>) -> bool {
    match command {
        Some(Command::Run(args)) => args.detach,
        None
        | Some(Command::Jobs {
            command: JobsCommand::Watch { .. } | JobsCommand::Wait { .. },
        })
        | Some(Command::Engine {
            command: args::EngineCommand::CheckUpdates { .. },
        }) => false,
        Some(_) => true,
    }
}

#[cfg(test)]
mod hint_regressions;
