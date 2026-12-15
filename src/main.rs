fn main() {
    if std::env::args().any(|arg| arg == "--version" || arg == "-V") {
        println!(
            "luwe-services {} (protocol {}.{})",
            env!("CARGO_PKG_VERSION"),
            luwe_services::PROTOCOL_MAJOR,
            luwe_services::PROTOCOL_MINOR
        );
        return;
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    if let Err(error) = runtime.block_on(luwe_services::daemon::run()) {
        eprintln!("luwe-services failed: {error}");
        std::process::exit(1);
    }
}
