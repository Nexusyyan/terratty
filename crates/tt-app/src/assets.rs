use std::borrow::Cow;

use gpui_kit::assets::{Assets, icon_assets};
use gpui_kit::{AssetSource, Result, SharedString};

icon_assets!(
    ExtraIcons,
    [
        Activity,
        ArrowRightLeft,
        Code,
        Columns2,
        Command,
        Database,
        Download,
        KeyRound,
        Lock,
        Pencil,
        Rows2,
        Server,
        ShieldCheck,
        Upload,
        Zap
    ]
);

/// Lean composite asset source combining `gpui-kit`'s default component icons with
/// only the 15 additional Lucide icons required by `terminal_tool`.
#[derive(Clone, Copy, Debug, Default)]
pub struct AppAssets;

impl AssetSource for AppAssets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        if let Ok(Some(bytes)) = ExtraIcons.load(path) {
            return Ok(Some(bytes));
        }
        Assets.load(path)
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        let mut items = ExtraIcons.list(path)?;
        if let Ok(mut defaults) = Assets.list(path) {
            items.append(&mut defaults);
        }
        Ok(items)
    }
}
