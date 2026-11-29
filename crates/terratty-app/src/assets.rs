use std::borrow::Cow;
use std::sync::{Arc, OnceLock};

use gpui_kit::assets::{Assets, icon_assets};
use gpui_kit::{App, AssetSource, Image, ImageFormat, RenderImage, Result, SharedString};

/// Embedded Retina PNG path for the full-color TerraTTY Light-Tile brand emblem.
pub const BRAND_LOGO_PATH: &str = "icons/terratty-logo-128.png";
/// Embedded monochrome vector mark path for TerraTTY.
#[allow(dead_code)]
pub const BRAND_MARK_PATH: &str = "icons/terratty-mark.svg";

const BRAND_LOGO_PNG: &[u8] = include_bytes!("../../../assets/icons/terratty-logo-128.png");
const BRAND_MARK_SVG: &[u8] = include_bytes!("../../../assets/icons/terratty-mark.svg");

static BRAND_LOGO_CACHE: OnceLock<Option<Arc<RenderImage>>> = OnceLock::new();

/// Synchronously decode and cache the full-color Retina TerraTTY brand emblem so it
/// paints immediately on Frame 0 with zero async asset-loader flicker.
pub fn brand_logo_image(cx: &App) -> Option<Arc<RenderImage>> {
    BRAND_LOGO_CACHE
        .get_or_init(|| {
            Image::from_bytes(ImageFormat::Png, BRAND_LOGO_PNG.to_vec())
                .to_image_data(cx.svg_renderer())
                .ok()
        })
        .clone()
}

icon_assets!(
    ExtraIcons,
    [
        Activity,
        ArrowRightLeft,
        ArrowUp,
        Boxes,
        Check,
        ChevronDown,
        ChevronRight,
        CircleCheck,
        Close,
        Code,
        Columns2,
        Command,
        Cpu,
        Database,
        Delete,
        Download,
        FileCode,
        FileText,
        Folder,
        FolderOpen,
        Gauge,
        Globe,
        KeyRound,
        LayoutGrid,
        List,
        Lock,
        Moon,
        Pencil,
        Play,
        Plug,
        Plus,
        RefreshCw,
        Rows2,
        Search,
        Server,
        Settings,
        ShieldCheck,
        Square,
        SquareTerminal,
        Sun,
        Terminal,
        Upload,
        Zap
    ]
);

/// Lean composite asset source combining `gpui-kit`'s default component icons with
/// the 15 additional Lucide icons and TerraTTY brand emblems.
#[derive(Clone, Copy, Debug, Default)]
pub struct AppAssets;

impl AssetSource for AppAssets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        match path {
            BRAND_LOGO_PATH => return Ok(Some(Cow::Borrowed(BRAND_LOGO_PNG))),
            BRAND_MARK_PATH => return Ok(Some(Cow::Borrowed(BRAND_MARK_SVG))),
            _ => {}
        }
        if let Ok(Some(bytes)) = ExtraIcons.load(path) {
            return Ok(Some(bytes));
        }
        Assets.load(path)
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        let mut items = ExtraIcons.list(path)?;
        if path.is_empty() || path == "icons" {
            items.push(SharedString::from(BRAND_LOGO_PATH));
            items.push(SharedString::from(BRAND_MARK_PATH));
        }
        if let Ok(mut defaults) = Assets.list(path) {
            items.append(&mut defaults);
        }
        Ok(items)
    }
}
