// 1. 編譯 ui/*.slint（固定用 fluent 樣式，macOS 開發機與 Windows 畫面一致；圖片原樣嵌入，執行時解碼）。
// 2. 只在 Windows 目標嵌入 manifest（requireAdministrator、UTF-8 code page、長路徑）、圖示與版本資訊。
fn main() {
    println!("cargo:rerun-if-changed=res/app.rc");
    println!("cargo:rerun-if-changed=res/app.manifest");
    println!("cargo:rerun-if-changed=res/app.ico");
    let config = slint_build::CompilerConfiguration::new()
        .with_style("fluent".into())
        .embed_resources(slint_build::EmbedResourcesKind::EmbedFiles);
    slint_build::compile_with_config("ui/app.slint", config).unwrap();
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        embed_resource::compile("res/app.rc", embed_resource::NONE)
            .manifest_required()
            .unwrap();
    }
}
