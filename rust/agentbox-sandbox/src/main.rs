#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
fn main() {
    if linux::run().is_err() {
        std::process::exit(125);
    }
}
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("agentbox-sandbox requires Linux");
    std::process::exit(125);
}
