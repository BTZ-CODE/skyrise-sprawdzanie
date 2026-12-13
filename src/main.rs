use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let (result, interactive) = skyrise_sprawdzanie::run_cli().await;
    let code = match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Błąd: {err}");
            ExitCode::FAILURE
        }
    };

    if interactive {
        skyrise_sprawdzanie::wait_for_enter();
    }

    code
}
