use std::future::Future;

use anyhow::{bail, Result};
use serde::de::DeserializeOwned;
use serde::Deserialize;

use crate::{
    api::projects,
    cmd::{
        config::OutputFormat,
        vaults::{ListVaults, VaultCommands, VaultSubcommand},
    },
    handlers::projects::update::validate_input,
    models::{
        api_client::{
            DeleteRequestApiResponse, GetRequestApiResponse, OutputError, RequestApiOptionResponse,
        },
        projects::{CreateProjectPayload, UpdateProjectPayload},
        validation::{InputValidationError, ProjectInputValidationError},
        vaults::{Vault, VaultList, VaultTableRow},
    },
    utils::{
        interaction,
        output::{get_formatted_json_string, get_output_format, ColorizeIfColoredOutput},
        spinner::request_spinner,
        tables::build::build_table,
        validation::{
            resource_name_has_id_format, validate_project_identifier, validate_project_name,
            validate_project_search, IdentifierResource,
        },
    },
};

/// Output settings every request and error shares.
#[derive(Clone, Copy)]
struct Output {
    json: bool,
    silent: bool,
}

impl Output {
    fn check(self, result: Result<(), InputValidationError>) -> Result<()> {
        if let Err(error) = result {
            if !self.silent {
                eprintln!();
            }
            bail!(error.format_error_output(self.json)?);
        }
        Ok(())
    }

    /// Sends the request behind a spinner and returns the response text.
    async fn send<R: Into<Result<Option<String>, OutputError>>>(
        self,
        request: impl Future<Output = Result<R, OutputError>>,
    ) -> Result<String> {
        let spinner = (!self.silent).then(request_spinner);
        let response = request.await;
        if let Some(mut spinner) = spinner {
            spinner.stop_and_persist("", "");
        }
        match response.and_then(Into::into) {
            Ok(text) => Ok(text.unwrap_or_default()),
            Err(error) => bail!(error.format_error_output(self.json)?),
        }
    }

    fn parse<T: DeserializeOwned>(self, text: &str) -> Result<T> {
        match serde_json::from_str(text) {
            Ok(value) => Ok(value),
            Err(_) => {
                bail!(OutputError::failed_to_deserialize_response_body()
                    .format_error_output(self.json)?)
            }
        }
    }

    fn done(self, message: &str) {
        if self.json {
            println!("{{}}");
        } else if !self.silent {
            eprintln!("{message}");
        }
    }
}

impl From<GetRequestApiResponse> for Result<Option<String>, OutputError> {
    fn from(response: GetRequestApiResponse) -> Self {
        match response {
            GetRequestApiResponse::Ok(data) => Ok(Some(data.text)),
            GetRequestApiResponse::Err(error) => Err(error),
        }
    }
}

impl From<RequestApiOptionResponse> for Result<Option<String>, OutputError> {
    fn from(response: RequestApiOptionResponse) -> Self {
        match response {
            RequestApiOptionResponse::Ok(data) => Ok(data.text),
            RequestApiOptionResponse::Err(error) => Err(error),
        }
    }
}

impl From<DeleteRequestApiResponse> for Result<Option<String>, OutputError> {
    fn from(response: DeleteRequestApiResponse) -> Self {
        match response {
            DeleteRequestApiResponse::Ok(data) => Ok(data.text),
            DeleteRequestApiResponse::Err(error) => Err(error),
        }
    }
}

pub async fn handle_vault_commands(
    cmd: VaultCommands,
    api_key: String,
    raw_output: bool,
    silent: bool,
    default_output_format: Option<OutputFormat>,
) -> Result<()> {
    let output = |json: bool| Output { json, silent };

    match cmd.subcommand {
        VaultSubcommand::List(mut args) => {
            let format = get_output_format(raw_output, default_output_format, args.format.take());
            list(api_key, args, format, silent).await
        }
        VaultSubcommand::Get(args) => {
            let format = get_output_format(raw_output, default_output_format, args.format);
            let output = output(format == OutputFormat::Json);
            output.check(validate_project_identifier(&args.identifier, true))?;
            let text = output
                .send(projects::get_project(api_key, args.identifier))
                .await?;
            let vault = output.parse::<Vault>(&text)?;
            match format {
                OutputFormat::Plain => print!("{vault}"),
                OutputFormat::Table => {
                    println!("{}", build_table(&vec![VaultTableRow::from(vault)]))
                }
                OutputFormat::Json => println!("{}", get_formatted_json_string(&vault, true)?),
            }
            Ok(())
        }
        VaultSubcommand::Create(args) => {
            let output = output(raw_output);
            output.check(validate_new_vault(&args.name, args.description.as_deref()))?;
            let data = CreateProjectPayload {
                name: args.name,
                description: args.description,
                create_default_environment: Some(true),
            };
            let text = output
                .send(projects::create_project(api_key, &data))
                .await?;
            let vault = output.parse::<Vault>(&text)?;
            if raw_output {
                println!("{}", get_formatted_json_string(&vault, true)?);
            } else {
                print!("{vault}");
            }
            Ok(())
        }
        VaultSubcommand::Update(args) => {
            let output = output(raw_output);
            output.check(validate_input(
                &args.identifier,
                &args.new_name,
                &args.description,
            ))?;
            if !args.force && interaction::confirm_opt("Are you sure?") != Some(true) {
                return Ok(());
            }
            let data = UpdateProjectPayload {
                name: args.new_name,
                description: args.description,
            };
            output
                .send(projects::update_project(api_key, args.identifier, &data))
                .await?;
            output.done("Vault updated.");
            Ok(())
        }
        VaultSubcommand::Delete(args) => {
            let output = output(raw_output);
            output.check(validate_project_identifier(&args.identifier, true))?;
            if !args.force {
                eprintln!(
                    "{}",
                    "All secrets in this vault will be deleted.".red_if_tty_stderr()
                );
                let typed = interaction::input(&format!("Type '{}' to confirm.", args.identifier));
                if typed != args.identifier {
                    eprintln!("Input does not match, action aborted.");
                    return Ok(());
                }
            }
            output
                .send(projects::delete_project(api_key, args.identifier))
                .await?;
            output.done("Vault deleted.");
            Ok(())
        }
        VaultSubcommand::Open(args) => {
            #[derive(Deserialize)]
            struct DashboardUrl {
                dashboard_url: String,
            }
            let output = output(raw_output);
            output.check(validate_project_identifier(&args.identifier, true))?;
            let text = output
                .send(projects::get_project_dashboard_url(
                    api_key,
                    args.identifier,
                ))
                .await?;
            let url = output.parse::<DashboardUrl>(&text)?.dashboard_url;
            if !silent {
                eprintln!("Opening URL: {url}");
            }
            if let Err(error) = webbrowser::open(&url) {
                eprintln!("Error opening URL: {error}");
            }
            Ok(())
        }
    }
}

async fn list(api_key: String, args: ListVaults, format: OutputFormat, silent: bool) -> Result<()> {
    let output = Output {
        json: format == OutputFormat::Json,
        silent,
    };
    if let Some(search) = &args.search {
        output.check(validate_project_search(search))?;
    }
    if args.page_size.is_some_and(|size| !(2..=30).contains(&size)) {
        output.check(Err(InputValidationError::Projects(
            ProjectInputValidationError::InvalidPageSize,
        )))?;
    }
    if args.page.is_some_and(|page| !(1..=1000).contains(&page)) {
        output.check(Err(InputValidationError::Projects(
            ProjectInputValidationError::InvalidPage,
        )))?;
    }

    let text = output
        .send(projects::list_projects(
            api_key,
            args.search,
            args.sort_by.map(Into::into),
            args.order,
            args.page,
            args.page_size,
        ))
        .await?;
    let vaults = output.parse::<VaultList>(&text)?;

    if format == OutputFormat::Json {
        println!("{}", get_formatted_json_string(&vaults, true)?);
        return Ok(());
    }
    if vaults.data.is_empty() {
        if !silent {
            eprintln!("No vaults found.");
        }
        return Ok(());
    }
    if format == OutputFormat::Table {
        let rows = vaults.data.into_iter().map(VaultTableRow::from);
        println!("{}", build_table(&rows.collect::<Vec<_>>()));
    } else {
        for vault in &vaults.data {
            println!("{vault}");
        }
    }
    println!("\n{}", vaults.pagination);
    Ok(())
}

fn validate_new_vault(name: &str, description: Option<&str>) -> Result<(), InputValidationError> {
    validate_project_name(name, false, true)?;
    if resource_name_has_id_format(IdentifierResource::Project, name) {
        return Err(InputValidationError::Projects(
            ProjectInputValidationError::NameUsingIdFormat,
        ));
    }
    if description.is_some_and(|description| description.len() > 255) {
        return Err(InputValidationError::Projects(
            ProjectInputValidationError::DescriptionTooLong,
        ));
    }
    Ok(())
}
