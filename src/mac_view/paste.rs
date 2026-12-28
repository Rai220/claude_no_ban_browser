//! Read only on a native Paste action. Keep image data out of the web view.
use crate::mac_session::MAX_PNG;
use objc2_app_kit::{
    NSBitmapImageFileType, NSBitmapImageRep, NSPasteboard, NSPasteboardTypeFileURL, NSPasteboardTypePNG,
    NSPasteboardTypeTIFF,
};
use objc2_foundation::{NSData, NSDictionary, NSString};
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;

const MAX_SOURCE: usize = 128 * 1024 * 1024;
const MAX_PIXELS: isize = 32_000_000;
const LARGE: &str = "Слишком большое изображение. Вставьте фрагмент до 32 Мп и 16 МиБ в формате PNG.";
const INVALID: &str =
    "Не удалось прочитать изображение. Скопируйте его заново или выберите файл через меню вложений.";

fn png(data: &NSData) -> Result<Vec<u8>, &'static str> {
    if data.length() > MAX_SOURCE {
        return Err(LARGE);
    }
    let rep = NSBitmapImageRep::imageRepWithData(data).ok_or(INVALID)?;
    let (w, h) = (rep.pixelsWide(), rep.pixelsHigh());
    if w <= 0 || h <= 0 || w.saturating_mul(h) > MAX_PIXELS {
        return Err(LARGE);
    }
    // Preserve original pixels and alpha, including Retina screenshots.
    if data.length() <= MAX_PNG {
        let bytes = data.to_vec();
        if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
            return Ok(bytes);
        }
    }
    // SAFETY: no untyped properties are supplied to the encoder.
    let encoded =
        unsafe { rep.representationUsingType_properties(NSBitmapImageFileType::PNG, &NSDictionary::new()) }
            .ok_or(INVALID)?;
    if encoded.length() > MAX_PNG {
        return Err(LARGE);
    }
    Ok(encoded.to_vec())
}

// Finder provides a file URL. Never send its path or an icon representing it.
fn file_image(raw: &str) -> Result<Option<Vec<u8>>, &'static str> {
    let Ok(url) = url::Url::parse(raw) else {
        return Ok(None);
    };
    if url.scheme() != "file" || url.host().is_some() {
        return Ok(None);
    }
    let path = url.to_file_path().map_err(|_| INVALID)?;
    let ext = path
        .extension()
        .and_then(|v| v.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if !matches!(
        ext.as_str(),
        "png" | "jpg" | "jpeg" | "tiff" | "tif" | "heic" | "webp" | "gif" | "bmp"
    ) {
        return Ok(None);
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| INVALID)?;
    let meta = file.metadata().map_err(|_| INVALID)?;
    if !meta.is_file() {
        return Err(INVALID);
    }
    if meta.len() > MAX_SOURCE as u64 {
        return Err(LARGE);
    }
    let mut bytes = Vec::new();
    file.take(MAX_SOURCE as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| INVALID)?;
    png(&NSData::with_bytes(&bytes)).map(Some)
}

pub(super) fn image(board: &NSPasteboard) -> Result<Option<Vec<u8>>, &'static str> {
    // SAFETY: AppKit's immutable pasteboard type constants.
    let (file, png_type, tiff) =
        unsafe { (NSPasteboardTypeFileURL, NSPasteboardTypePNG, NSPasteboardTypeTIFF) };
    if let Some(url) = board.stringForType(file) {
        return file_image(&url.to_string());
    }
    for typ in [png_type, tiff, &NSString::from_str("public.jpeg")] {
        if let Some(data) = board.dataForType(typ) {
            return png(&data).map(Some);
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ICON: &[u8] = include_bytes!("../../assets/icon.png");

    #[test]
    fn image_paste_uses_a_private_board_and_preserves_pixels() {
        let board = NSPasteboard::pasteboardWithUniqueName();
        let data = NSData::with_bytes(ICON);
        let rep = NSBitmapImageRep::imageRepWithData(&data).unwrap();
        let tiff = rep.TIFFRepresentation().unwrap();
        unsafe {
            assert!(
                board.setString_forType(&NSString::from_str("text"), objc2_app_kit::NSPasteboardTypeString)
            );
            assert_eq!(image(&board), Ok(None));
            assert!(board.setData_forType(Some(&data), NSPasteboardTypePNG));
            assert_eq!(image(&board).unwrap().unwrap(), ICON);
            board.clearContents();
            assert!(board.setData_forType(Some(&tiff), NSPasteboardTypeTIFF));
        }
        let bytes = image(&board).unwrap().unwrap();
        assert!(bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
        let decoded = NSBitmapImageRep::imageRepWithData(&NSData::with_bytes(&bytes)).unwrap();
        assert_eq!(
            (decoded.pixelsWide(), decoded.pixelsHigh()),
            (rep.pixelsWide(), rep.pixelsHigh())
        );
        board.clearContents();
    }

    #[test]
    fn finder_accepts_only_local_images() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("снимок экрана.png");
        std::fs::write(&path, ICON).unwrap();
        let url = url::Url::from_file_path(&path).unwrap();
        assert_eq!(file_image(url.as_str()).unwrap().unwrap(), ICON);
        for other in [
            "https://example.org/demo.png",
            "file://example.org/demo.png",
            "file:///demo.txt",
        ] {
            assert_eq!(file_image(other), Ok(None));
        }
        let link = dir.path().join("link.png");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(file_image(url::Url::from_file_path(&link).unwrap().as_str()).is_err());
        std::fs::write(path, b"not an image").unwrap();
        assert!(file_image(url.as_str()).is_err());
    }
}
