// 仅 Windows 目标嵌入图标；embed-resource 同时支持 MSVC (rc.exe) 和 GNU (windres)。
fn main() {
    println!("cargo:rerun-if-changed=assets");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        embed_resource::compile("assets/sentinel.rc", embed_resource::NONE)
            .manifest_required()
            .expect("嵌入图标失败");
    }
}
