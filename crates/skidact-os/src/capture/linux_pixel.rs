use x11rb::connection::Connection as _;
use x11rb::protocol::xproto::{ImageOrder, Screen};
use x11rb::rust_connection::RustConnection;

use crate::capture::PixelFormat;
use crate::error::OsError;

pub(crate) struct PixelLayout {
    pub(crate) depth: u8,
    pub(crate) bpp: u8,
    pub(crate) scanline_pad: u8,
    pub(crate) msb_first: bool,
    pub(crate) red_mask: u32,
    pub(crate) green_mask: u32,
    pub(crate) blue_mask: u32,
}

impl PixelLayout {
    pub(crate) fn from_x11(
        conn: &RustConnection,
        screen: &Screen,
        depth: u8,
        visual_id: u32,
    ) -> Self {
        let setup = conn.setup();
        let pf = setup.pixmap_formats.iter().find(|p| p.depth == depth);
        let bpp = pf.map_or(if depth <= 16 { 16 } else { 32 }, |p| p.bits_per_pixel);
        let scanline_pad = pf.map_or(32, |p| p.scanline_pad.max(8));
        let msb_first = setup.image_byte_order == ImageOrder::MSB_FIRST;

        let visual = screen
            .allowed_depths
            .iter()
            .filter(|d| d.depth == depth)
            .flat_map(|d| d.visuals.iter())
            .find(|v| v.visual_id == visual_id);
        let (red_mask, green_mask, blue_mask) = match visual {
            Some(v) => (v.red_mask, v.green_mask, v.blue_mask),
            None if depth == 16 => (0xf800, 0x07e0, 0x001f),
            None if depth == 30 => (0x3ff0_0000, 0x000f_fc00, 0x0000_03ff),
            None => (0x00ff_0000, 0x0000_ff00, 0x0000_00ff),
        };
        Self {
            depth,
            bpp,
            scanline_pad,
            msb_first,
            red_mask,
            green_mask,
            blue_mask,
        }
    }
}

pub(crate) fn convert_zpixmap(
    raw: &[u8],
    layout: &PixelLayout,
    src_w: u32,
    src_h: u32,
    dst_w: u32,
    dst_h: u32,
    fmt: PixelFormat,
) -> Result<Vec<u8>, OsError> {
    let bpp = usize::from(layout.bpp.max(8));
    let bytes_per_px = bpp / 8;
    if !matches!(bytes_per_px, 2 | 3 | 4) {
        return Err(OsError::unsupported_platform());
    }
    let pad = usize::from(layout.scanline_pad.max(8));
    let row_bytes = (src_w as usize)
        .saturating_mul(bpp)
        .div_ceil(pad)
        .saturating_mul(pad / 8);
    if raw.len() < row_bytes.saturating_mul(src_h as usize) {
        return Err(OsError::action_failed("truncated X11 ZPixmap image"));
    }

    let out_len = (dst_w as usize)
        .saturating_mul(dst_h as usize)
        .saturating_mul(4);
    let mut out = vec![0u8; out_len];
    let alpha_mask = if layout.depth == 32 {
        !(layout.red_mask | layout.green_mask | layout.blue_mask)
    } else {
        0
    };

    for dy in 0..dst_h {
        let sy = ((u64::from(dy) * u64::from(src_h)) / u64::from(dst_h.max(1))) as usize;
        let row_off = sy.saturating_mul(row_bytes);
        for dx in 0..dst_w {
            let sx = ((u64::from(dx) * u64::from(src_w)) / u64::from(dst_w.max(1))) as usize;
            let px = read_pixel(
                raw,
                row_off.saturating_add(sx.saturating_mul(bytes_per_px)),
                bytes_per_px,
                layout.msb_first,
            );
            let r = extract_channel(px, layout.red_mask);
            let g = extract_channel(px, layout.green_mask);
            let b = extract_channel(px, layout.blue_mask);
            let a = if alpha_mask != 0 {
                extract_channel(px, alpha_mask)
            } else {
                255
            };
            let d_off = ((dy as usize) * (dst_w as usize) + (dx as usize)) * 4;
            let ordered = match fmt {
                PixelFormat::Bgra8 => [b, g, r, a],
                PixelFormat::Rgba8 => [r, g, b, a],
            };
            if let Some(dst) = out.get_mut(d_off..d_off + 4) {
                dst.copy_from_slice(&ordered);
            }
        }
    }
    Ok(out)
}

fn read_pixel(raw: &[u8], off: usize, bytes_per_px: usize, msb_first: bool) -> u32 {
    let mut val = 0u32;
    for i in 0..bytes_per_px {
        let byte = u32::from(raw.get(off + i).copied().unwrap_or(0));
        let shift = if msb_first {
            (bytes_per_px - 1 - i) * 8
        } else {
            i * 8
        };
        val |= byte << shift;
    }
    val
}

fn extract_channel(pixel: u32, mask: u32) -> u8 {
    if mask == 0 {
        return 0;
    }
    let shift = mask.trailing_zeros();
    let max_val = mask >> shift;
    if max_val == 0 {
        return 0;
    }
    let scaled =
        (u64::from((pixel & mask) >> shift) * 255 + u64::from(max_val) / 2) / u64::from(max_val);
    scaled as u8
}
