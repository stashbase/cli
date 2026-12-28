use clap::Args;

#[derive(Debug, Args)]
#[command(override_usage = "login [OPTIONS]")]
pub struct LoginCommand {
    /// Profile to save the API key in
    #[arg(long = "profile")]
    pub profile: Option<String>,
}
