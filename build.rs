fn main() {
    println!("cargo:rerun-if-changed=assets/AppIcon.ico");
    println!("cargo:rerun-if-changed=Cargo.toml");
    #[cfg(windows)]
    winresource::WindowsResource::new()
        .set_icon("assets/AppIcon.ico")
        .set("ProductName", "minibrowser")
        .set("FileDescription", "minibrowser")
        .set("OriginalFilename", "minibrowser.exe")
        .compile()
        .expect("Windows SDK resource compiler");
}
