// xmlward: a memory-safe xmllint replacement. One static binary, no libxml2.
mod chars; mod xml; mod parse; mod dtd; mod dom; mod xpath; mod stream; mod check; mod mcp; mod json; mod cli; mod fuzz;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = cli::run(args);
    std::process::exit(code);
}
