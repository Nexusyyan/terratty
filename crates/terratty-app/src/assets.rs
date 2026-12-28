use std::borrow::Cow;
use std::sync::{Arc, OnceLock};

use gpui_kit::assets::{Assets, IconName, icon_assets};
use gpui_kit::component::Icon;
use gpui_kit::{
    AnyElement, App, AssetSource, Hsla, Image, ImageFormat, IntoElement, RenderImage, Result,
    SharedString, Styled, px, svg,
};
use terratty_core::HostOs;

/// Embedded Retina PNG path for the full-color TerraTTY Light-Tile brand emblem.
pub const BRAND_LOGO_PATH: &str = "icons/terratty-logo-128.png";
/// Embedded monochrome vector mark path for TerraTTY.
#[allow(dead_code)]
pub const BRAND_MARK_PATH: &str = "icons/terratty-mark.svg";

const BRAND_LOGO_PNG: &[u8] = include_bytes!("../../../assets/icons/terratty-logo-128.png");
const BRAND_MARK_SVG: &[u8] = include_bytes!("../../../assets/icons/terratty-mark.svg");

const OS_UBUNTU_SVG: &[u8] = include_bytes!("../../../assets/icons/os/ubuntu.svg");
const OS_DEBIAN_SVG: &[u8] = include_bytes!("../../../assets/icons/os/debian.svg");
const OS_WINDOWS_SVG: &[u8] = include_bytes!("../../../assets/icons/os/windows.svg");
const OS_MACOS_SVG: &[u8] = include_bytes!("../../../assets/icons/os/macos.svg");
const OS_OPENWRT_SVG: &[u8] = include_bytes!("../../../assets/icons/os/openwrt.svg");
const OS_LINUX_SVG: &[u8] = include_bytes!("../../../assets/icons/os/linux.svg");
const OS_ALPINE_SVG: &[u8] = include_bytes!("../../../assets/icons/os/alpine.svg");
const OS_ARCH_SVG: &[u8] = include_bytes!("../../../assets/icons/os/arch.svg");
const OS_FEDORA_SVG: &[u8] = include_bytes!("../../../assets/icons/os/fedora.svg");
const OS_RHEL_SVG: &[u8] = include_bytes!("../../../assets/icons/os/rhel.svg");
const OS_FREEBSD_SVG: &[u8] = include_bytes!("../../../assets/icons/os/freebsd.svg");

/// Return the embedded monochrome SVG asset path for a detected or selected [`HostOs`].
pub const fn os_icon_asset_path(os: HostOs) -> Option<&'static str> {
    match os {
        HostOs::Auto => None,
        HostOs::Ubuntu => Some("icons/os/ubuntu.svg"),
        HostOs::Debian => Some("icons/os/debian.svg"),
        HostOs::Windows => Some("icons/os/windows.svg"),
        HostOs::MacOs => Some("icons/os/macos.svg"),
        HostOs::OpenWrt => Some("icons/os/openwrt.svg"),
        HostOs::Linux => Some("icons/os/linux.svg"),
        HostOs::Alpine => Some("icons/os/alpine.svg"),
        HostOs::Arch => Some("icons/os/arch.svg"),
        HostOs::Fedora => Some("icons/os/fedora.svg"),
        HostOs::Rhel => Some("icons/os/rhel.svg"),
        HostOs::FreeBsd => Some("icons/os/freebsd.svg"),
    }
}

/// Render the embedded monochrome vector OS logo (falling back to a Lucide icon for `HostOs::Auto`).
pub fn render_os_icon(os: HostOs, fallback: IconName, size_px: f32, color: Hsla) -> AnyElement {
    if let Some(path) = os_icon_asset_path(os) {
        svg()
            .path(path)
            .w(px(size_px))
            .h(px(size_px))
            .flex_shrink_0()
            .text_color(color)
            .into_any_element()
    } else {
        Icon::new(fallback)
            .w(px(size_px))
            .h(px(size_px))
            .text_color(color)
            .into_any_element()
    }
}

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
        Bot,
        Boxes,
        Check,
        ChevronDown,
        ChevronRight,
        CircleCheck,
        Close,
        Code,
        Columns2,
        Command,
        Copy,
        Cpu,
        Database,
        Delete,
        Download,
        Eraser,
        FileCode,
        FileText,
        Folder,
        FolderOpen,
        Gauge,
        Globe,
        KeyRound,
        Keyboard,
        LayoutGrid,
        List,
        Lock,
        Moon,
        Pause,
        Pencil,
        Play,
        Plug,
        Plus,
        RefreshCw,
        RotateCcw,
        Rows2,
        Search,
        Server,
        Settings,
        Shield,
        ShieldCheck,
        ShieldPlus,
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
            "icons/os/ubuntu.svg" => return Ok(Some(Cow::Borrowed(OS_UBUNTU_SVG))),
            "icons/os/debian.svg" => return Ok(Some(Cow::Borrowed(OS_DEBIAN_SVG))),
            "icons/os/windows.svg" => return Ok(Some(Cow::Borrowed(OS_WINDOWS_SVG))),
            "icons/os/macos.svg" => return Ok(Some(Cow::Borrowed(OS_MACOS_SVG))),
            "icons/os/openwrt.svg" => return Ok(Some(Cow::Borrowed(OS_OPENWRT_SVG))),
            "icons/os/linux.svg" => return Ok(Some(Cow::Borrowed(OS_LINUX_SVG))),
            "icons/os/alpine.svg" => return Ok(Some(Cow::Borrowed(OS_ALPINE_SVG))),
            "icons/os/arch.svg" => return Ok(Some(Cow::Borrowed(OS_ARCH_SVG))),
            "icons/os/fedora.svg" => return Ok(Some(Cow::Borrowed(OS_FEDORA_SVG))),
            "icons/os/rhel.svg" => return Ok(Some(Cow::Borrowed(OS_RHEL_SVG))),
            "icons/os/freebsd.svg" => return Ok(Some(Cow::Borrowed(OS_FREEBSD_SVG))),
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

#[cfg(test)]
mod tests {
    use gpui_kit::AssetSource;

    use super::{AppAssets, IconName};

    #[test]
    fn critical_chrome_and_admin_icons_are_embedded() {
        let required = [
            IconName::ArrowRightLeft,
            IconName::Check,
            IconName::ChevronDown,
            IconName::ChevronRight,
            IconName::Close,
            IconName::Copy,
            IconName::Delete,
            IconName::Download,
            IconName::Eraser,
            IconName::Globe,
            IconName::Keyboard,
            IconName::Play,
            IconName::Plus,
            IconName::RotateCcw,
            IconName::Shield,
            IconName::ShieldPlus,
            IconName::ShieldCheck,
            IconName::SquareTerminal,
            IconName::Server,
            IconName::Settings,
            IconName::Upload,
            IconName::Zap,
            IconName::WindowMinimize,
            IconName::WindowMaximize,
            IconName::WindowRestore,
            IconName::WindowClose,
        ];
        for icon in required {
            let path = icon.path();
            let loaded = AppAssets
                .load(path.as_ref())
                .expect("asset load should not error");
            assert!(
                loaded.as_ref().is_some_and(|b| !b.is_empty()),
                "embedded icon asset missing for path '{path}'"
            );
        }
    }
}
